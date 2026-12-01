"""Apply one plain-English network change: AI -> MCP tool call -> flow JSON -> DevOps pipeline -> hardware.

  python3 -m tools.intent_change "Block host1 from pinging host2."
  python3 -m tools.intent_change "Allow ping between host1 and host2."     # forward rules, or removes our block
  python3 -m tools.intent_change --no-prod "..."                           # stop after the pipeline

0. Source of truth: Walker's B1 analyst is run live (sdn_analyst.walker_view): the hosts the DHCP app saw and
   where, which switches are connected, their ports, and every installed rule.
1. The configured model (sdn.env primary, then the fallbacks) gets Walker's whole snapshot (live_network) with the
   request, the host inventory and the rules this runner owns, and picks one B2 MCP tool: propose_flow_add (rules the AI
   writes: block, allow/forward, restrict) or propose_flow_remove (delete one of our rule groups), or answers in words (then nothing changes).
   If code finds that pick does not match the words typed (or the MCP server refuses it), or the AI answered in
   words to a plain block/undo request, the AI is asked once more with the reason. At most two answers.
2. The local MCP server compiles that call into Ryu flow JSON from Walker's snapshot.
   Policy rules (code, not the AI) then reject it before anything is applied when it does not match the snapshot,
   or rule 1: names an unknown host/rule/switch, rule 2: conflicts with a rule already installed (the UI can
   turn rule 2 off), rule 3: would disrupt protected traffic (management, DHCP, DNS).
3. The change goes to the B4 pipeline API (Jenkins on Boulder), on top of the rules this
   runner already put on the hardware. Tests: every live host pings the gateway, and for an allow, the two hosts
   ping each other. The pipeline builds its
   virtual copy of the network from the NSOT file, so the run also checks it tested that same file.
4. Only when the pipeline passed, and tested exactly this change on this NSOT, the change waits for a person:
   nothing touches the switches until someone clicks Apply on the page (or runs --apply <id>) within 10 minutes.
   Apply reads the network again and refuses if the B2 rules on the switches changed since the pipeline tested
   them; otherwise the rules are added/removed through the controller's Ryu REST API and read back.

  python3 -m tools.intent_change --apply <id>                              # confirm a change waiting for approval

Every run is appended to the change history that the SDN UI shows. Prints one JSON result.
While a run is in progress, running.json in the data folder says which step it is on (the UI shows it).
Exit status: 0 applied, waiting for approval or nothing to do, 2 rejected/stopped/expired/stale, 1 error.
"""
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request
import uuid

from sdn_analyst import walker_view
from sdn_analyst.flow_intent import FlowIntentClient
from sdn_analyst.flow_mcp import AI_COOKIE_PREFIX, canonical_sha
from sdn_analyst.mcp_simulation import StdioMCPClient
from sdn_analyst.model import dump, model_order, settings, utc
from sdn_analyst.policy_check import RULES, check_policy, intent_problems, missed_call, reading

GATE = 'http://10.9.8.182:8787/api/v1/validate'
RYU = 'http://10.200.0.70:8080'
IDENTITY = ('dpid', 'table_id', 'priority', 'cookie', 'match')
APPROVAL_SECONDS = 600  # a change that passed the pipeline waits this long for Apply
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
# The production Ryu reports matches with OpenFlow 1.0 names; translate them before comparing.
LEGACY_MATCH = {'dl_type': 'eth_type', 'nw_src': 'ipv4_src', 'nw_dst': 'ipv4_dst', 'nw_proto': 'ip_proto',
                'dl_src': 'eth_src', 'dl_dst': 'eth_dst', 'tp_src': 'tcp_src', 'tp_dst': 'tcp_dst'}


def actions_text(actions):
    return ['%s:%s' % (a.get('type'), a.get('port')) if isinstance(a, dict) else str(a) for a in actions or []]


def read_back(table, f):
    """Entries in a Ryu flow table that are this rule (same cookie, priority, table and match)."""
    found = []
    for e in table:
        match = {LEGACY_MATCH.get(k, k): v for k, v in (e.get('match') or {}).items()}
        if (e.get('cookie') == f['cookie'] and e.get('priority') == f['priority']
                and e.get('table_id') == f.get('table_id', 0) and match == f['match']
                and actions_text(e.get('actions')) == actions_text(f.get('actions', []))):
            found.append(e)
    return found


def ai_inventory(nsot):
    """What the AI may name: host IDs with their data IPs, and the gateway."""
    return {'hosts': {h: str(ipaddress.ip_interface(spec['ip']).ip) for h, spec in sorted(nsot['hosts'].items()) if spec.get('ip')},
            'gateway': 'gateway', 'gateway_ip': str(ipaddress.ip_interface(nsot['router']['lan_ip']).ip)}


def endpoint_ids(arguments, nsot):
    """An exact host or gateway IP given as src/dst becomes its inventory ID (the MCP tool takes IDs)."""
    if not isinstance(arguments, dict):
        return arguments
    ids = {ip: h for h, ip in ai_inventory(nsot)['hosts'].items()}
    ids[ai_inventory(nsot)['gateway_ip']] = 'gateway'
    return {k: ids.get(v, v) if k in ('src', 'dst') and isinstance(v, str) else v for k, v in arguments.items()}


def rebuilt_id(cookie, live, names):
    """The flow_id the MCP compiler gave a group, worked out again from its rules on the switch (when the record
    of it is lost), or None."""
    entries = [{'dpid': e['dpid'], 'table_id': e['table_id'], 'priority': e['priority'], 'match': e['match'],
                'actions': [{'type': 'OUTPUT', 'port': int(a[7:])} if isinstance(a, str) and a[7:].isdigit() else a
                            for a in e['actions']]} for e in live]
    entries.sort(key=canonical_sha)
    candidates = [canonical_sha({'add': entries})]
    ips = sorted({e['match'].get(k) for e in live for k in ('ipv4_src', 'ipv4_dst', 'arp_spa', 'arp_tpa') if e['match'].get(k)})
    if len(ips) == 2 and all(ip in names for ip in ips):  # an allow: keyed by the two hosts in name order
        by_name = sorted(ips, key=lambda ip: names[ip])
        candidates.append(canonical_sha({'allow': by_name, 'entries': entries}))
    if len(live) == 1:  # a block from before rules were written by the AI
        candidates.append(canonical_sha({k: v for k, v in live[0].items() if k != 'cookie'}))
    for identity in candidates:
        if (AI_COOKIE_PREFIX << 48) | int(identity[:12], 16) == cookie:
            return 'b2-' + identity[:20]
    return None


def live_blocks(truth, records):
    """The B2 rules on the switches right now, read from Walker's snapshot: every flow with the AI cookie prefix,
    grouped by cookie (a block is one rule; an allow is all the rules of one host pair, sharing one cookie).
    Each group keeps its flow ID and what the runner remembers (who asked, build, undo sentence) from its records,
    matched by cookie; a block found with no record gets the ID the MCP compiler gives it. Records whose rules are
    gone are dropped."""
    names = {ip: h for h, ip in ai_inventory(truth)['hosts'].items()}
    names[ai_inventory(truth)['gateway_ip']] = 'gateway'
    by_cookie = {rule.get('cookie', (rule.get('entry') or {}).get('cookie')): (fid, rule) for fid, rule in records.items()}
    groups = {}
    for dpid, flows in truth['tables'].items():
        for f in flows:
            if isinstance(f.get('cookie'), int) and f['cookie'] >> 48 == AI_COOKIE_PREFIX:
                match = {LEGACY_MATCH.get(k, k): v for k, v in (f.get('match') or {}).items()}
                groups.setdefault(f['cookie'], []).append(
                    {'dpid': int(dpid), 'table_id': f.get('table_id', 0), 'priority': f.get('priority'), 'match': match,
                     'actions': list(f.get('actions') or []), 'cookie': f['cookie']})
    owned = {}
    for cookie, live in sorted(groups.items()):
        known, record = by_cookie.get(cookie, (None, {}))
        verdicts = {'drop' if not e['actions'] else 'forward' for e in live}
        kind = 'block' if verdicts == {'drop'} else 'allow' if verdicts == {'forward'} else 'rules'
        if kind == 'block':
            m = live[0]['match']
            intent = {'src': names.get(m.get('ipv4_src', m.get('arp_spa'))), 'dst': names.get(m.get('ipv4_dst', m.get('arp_tpa'))),
                      'action': 'block'}
            fid = known or rebuilt_id(cookie, live, names) or 'b2-cookie-%x' % cookie
        else:
            pair = sorted({names.get(e['match'].get(k), e['match'].get(k)) for e in live for k in ('ipv4_src', 'ipv4_dst', 'arp_spa', 'arp_tpa')
                           if e['match'].get(k)})
            intent = {'src': pair[0] if pair else None, 'dst': pair[-1] if pair else None, 'action': kind}
            fid = known or rebuilt_id(cookie, live, names) or 'b2-cookie-%x' % cookie
        intent = record.get('intent') or intent  # what the runner remembers (e.g. the AI's summary) wins
        # entries: what this runner sent when it has the record (Ryu's read-back writes actions differently)
        entries = record.get('entries') or ([record['entry']] if record.get('entry') else live)
        if len(entries) != len(live):
            entries = live
        owned[fid] = dict(record, kind=kind, cookie=cookie, pair=[intent.get('src'), intent.get('dst')], entries=entries,
                          entry=entries[0], intent=intent, live=True, live_rules=len(live),
                          switch_view=policy_view(kind, intent, entries, truth), undo=undo_hint(fid, intent))
    return owned


def utc_in(seconds):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + seconds))


def identities(entries):
    """The B2 rules a change was tested on top of, as a comparable list."""
    return sorted(canonical_sha({k: e[k] for k in IDENTITY}) for e in entries)


class Stop(Exception):
    """End the run with this outcome and message."""

    def __init__(self, outcome, message):
        super().__init__(message)
        self.outcome = outcome


def http(method, url, body=None, timeout=20):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method,
                                     headers={'Content-Type': 'application/json', 'Accept': 'application/json'})
    with OPENER.open(request, timeout=timeout) as response:
        text = response.read().decode()
    return json.loads(text) if text.strip() else None


def switch_view(entry, nsot):
    """One readable line for a rule, with switch and port names from the source of truth."""
    name = next(n for n, sw in nsot['switches'].items() if int(sw['dpid'], 16) == entry['dpid'])
    ports = {number: interface for interface, number in nsot['switches'][name]['openflow_ports'].items()}
    m = {LEGACY_MATCH.get(k, k): v for k, v in entry['match'].items()}
    if m.get('eth_type') == 2054:
        what = 'arp %s -> %s' % (m.get('arp_spa', 'any'), m.get('arp_tpa', 'any'))
    elif m.get('eth_type') == 2048:
        what = '%s %s -> %s' % ({1: 'icmp', 6: 'tcp', 17: 'udp'}.get(m.get('ip_proto'), 'ipv4'), m.get('ipv4_src', 'any'), m.get('ipv4_dst', 'any'))
    else:
        what = 'any traffic'
    what += ''.join(' %s %s' % (k, m[k]) for k in ('tcp_src', 'tcp_dst', 'udp_src', 'udp_dst', 'eth_src', 'eth_dst') if k in m)
    out = actions_text(entry.get('actions'))
    action = 'DROP' if not out else ', '.join('out %s (%s)' % (a[7:], ports.get(int(a[7:]) if a[7:].isdigit() else a[7:], '?'))
                                             if a.startswith('OUTPUT:') else a for a in out)
    where = 'in_port %s (%s) ' % (m['in_port'], ports.get(m['in_port'], '?')) if 'in_port' in m else 'any port '
    return {'switch': name, 'rule': 'table %s priority %s cookie %#018x: %s%s %s' % (
        entry.get('table_id', 0), entry['priority'], entry['cookie'], where, what, action)}


def policy_view(kind, intent, entries, nsot):
    """One line for a whole rule group (what the page lists under rules on the switches)."""
    if kind == 'block' and len(entries) == 1:
        return switch_view(entries[0], nsot)
    switches = []
    for e in entries:
        name = switch_view(e, nsot)['switch']
        if name not in switches:
            switches.append(name)
    if intent.get('summary'):  # rules the AI wrote
        return {'switch': ', '.join(switches), 'rule': '%d rule%s, cookie %#018x: %s' % (
            len(entries), '' if len(entries) == 1 else 's', entries[0]['cookie'], intent['summary'])}
    return {'switch': ', '.join(switches),
            'rule': '%d rules, priority %s cookie %#018x: ICMP + ARP between %s and %s forwarded both ways via %s' % (
                len(entries), entries[0]['priority'], entries[0]['cookie'], intent.get('src'), intent.get('dst'), ' + '.join(switches))}


def undo_hint(flow_id, intent):
    if intent.get('action') not in ('block', 'allow') or not (intent.get('src') and intent.get('dst')):
        return 'Remove %s' % flow_id
    if intent.get('action') == 'allow':
        return 'Remove the allow between %s and %s' % (intent['src'], intent['dst'])
    return 'Remove the block from %s to %s' % (intent['src'], intent['dst'])


class Runner:
    def __init__(self, args, http=http, sleep=time.sleep, collect=None):
        self.args, self.http, self.sleep = args, http, sleep
        self.collect = collect or (lambda: walker_view.collect(getattr(args, 'walker', None) or walker_view.WALKER))
        self.data = Path(args.data)
        self.history = self.data / 'history.jsonl'
        self.active_path = self.data / 'active-flows.json'
        self.running_path = self.data / 'running.json'
        self.pending_path = self.data / 'pending.json'  # the one change waiting for Apply
        self.current = None

    def append_history(self, record):
        with open(self.history, 'a') as stream:
            os.chmod(self.history, 0o600)
            stream.write(json.dumps(record, allow_nan=False) + '\n')

    def read_pending(self):
        try:
            value = json.loads(self.pending_path.read_text())
            return value if isinstance(value, dict) and value.get('id') else None
        except (OSError, ValueError):
            return None

    def drop_pending(self, outcome, by, message):
        """Forget the waiting change and say why in the history (the page shows it on that change)."""
        pending = self.read_pending()
        if not pending:
            return
        self.pending_path.unlink()
        self.append_history({'id': time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + uuid.uuid4().hex[:6],
                             'at': utc(), 'kind': 'approval', 'outcome': outcome, 'of': pending['id'],
                             'request': pending['request'], 'by': by, 'message': message})

    def progress(self, step):
        """Tell the UI which step the run is on: ai, policy, pipeline, hardware."""
        self.current['step'], self.current['step_at'] = step, utc()
        temporary = self.data / 'running.json.tmp'
        temporary.write_text(json.dumps(self.current))
        os.replace(temporary, self.running_path)

    # ------------------------------------------------------------------ steps
    def settings(self):
        """Flags set from the UI (Change history page). Anything unreadable means the safe default."""
        try:
            value = json.loads((self.data / 'settings.json').read_text())
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}

    def rules_off(self):
        """Policy rules turned off from the UI. Unknown names are ignored; unreadable settings = every rule on."""
        value = self.settings()
        off = value.get('rules_off') if isinstance(value.get('rules_off'), list) else []
        return {r for r in off if r in RULES} | ({'conflicts'} if value.get('allow_conflicts') is True else set())

    def policy(self, call, proposal, truth, active, mcp_error):
        """Connected switches and installed rules come from the same Walker snapshot as everything else."""
        connected = set(truth['connected_dpids'])
        tables = {int(dpid): flows for dpid, flows in truth['tables'].items()}
        return check_policy(call, proposal, truth, active, connected, tables, False, mcp_error, self.args.request,
                            disabled=self.rules_off())

    def ask(self, client, models, inventory, labels, tools, previous_attempt, live=None):
        failures = []
        for model in models:
            try:
                return client.propose(self.args.request, inventory, labels, tools, model, previous_attempt, live), model, failures
            except (ValueError, RuntimeError, TimeoutError, OSError) as exc:
                failures.append('%s: %s' % (model, client.redact(exc)[:300]))
        raise Stop('error', 'No configured model answered. ' + ' | '.join(failures))

    def choose(self, run_dir, inventory, labels, nsot_path, registry_path, live=None):
        """Steps 1-2: the model's native tool call, then the real MCP tools/call. A pick the code checks would
        reject (or words where a plain block/undo was asked) gets one more try, with the reason."""
        truth = json.loads(Path(nsot_path).read_text())
        owned = {fid: {'intent': intent} for fid, intent in labels.items()}
        with StdioMCPClient('sdn_analyst.flow_mcp', ['--nsot', str(nsot_path), '--owned-flows', str(registry_path)],
                            run_dir / 'mcp') as mcp:
            tools = mcp.tools()
            if not labels:  # nothing of ours is on the switches: there is nothing to remove
                tools = [t for t in tools if t['name'] != 'propose_flow_remove']
            config = settings(self.args.settings)
            models = [self.args.model] if self.args.model else [model for _, model in model_order(config)]
            client = FlowIntentClient(config, run_dir / 'model', max_calls=2 * len(models), timeout=60, tool_choice='auto')
            attempts, previous = [], None
            for _ in range(2):
                choice, model, failures = self.ask(client, models, inventory, labels, tools, previous, live)
                answer = choice['answer']
                call = receipt = None
                if answer['tool'] is None:
                    problem = missed_call(self.args.request, owned, truth)
                else:
                    call = {'name': answer['tool'], 'arguments': endpoint_ids(answer['arguments'], truth)}
                    receipt = mcp.request('tools/call', call)
                    # with "Matches your request" turned off, a mismatch is not a reason to ask again
                    problems = [] if 'intent' in self.rules_off() else intent_problems(self.args.request, call, owned, truth)
                    if receipt.get('isError'):
                        problems.append('the MCP server refused it: ' + receipt['content'][0]['text'])
                    problem = '; '.join(problems) or None
                attempts.append({'model': model, 'resolved_model': choice['model'], 'tool': answer['tool'],
                                 'arguments': answer['arguments'], 'text': answer.get('text'),
                                 'fallbacks_used': failures, 'not_accepted': problem})
                if not problem:
                    break
                previous = {'your_answer': {'tool': answer['tool'], 'arguments': answer['arguments'],
                                            'text': (answer.get('text') or '')[:500] or None},
                            'not_accepted_because': problem,
                            'how_the_checks_read_the_request': reading(self.args.request, owned, truth)}
            ai = dict(attempts[-1], attempts=attempts,
                      live_network_sent=None if live is None else {
                          'collected_at': live.get('collected_at'),
                          'bytes': len(json.dumps(live, separators=(',', ':')))})
            return ai, call, receipt

    def push(self, flows, remove):
        """Step 4: write to the hardware controller and read the result back."""
        connected = set(self.http('GET', self.args.ryu + '/stats/switches') or [])
        missing = sorted({f['dpid'] for f in flows + remove} - connected)
        if missing:
            raise Stop('error', 'Switch dpid %s is not connected to the controller; nothing was written' % missing)
        for f in flows:
            self.http('POST', self.args.ryu + '/stats/flowentry/add', f)
        for f in remove:
            self.http('POST', self.args.ryu + '/stats/flowentry/delete_strict', f)
        self.sleep(1)

        def found(f):
            table = (self.http('GET', '%s/stats/flow/%d' % (self.args.ryu, f['dpid'])) or {}).get(str(f['dpid']), [])
            return read_back(table, f)
        checks = [{'check': 'rule installed and read back', 'dpid': f['dpid'],
                   'ok': bool(found(f))} for f in flows]  # same cookie, priority, table, match and actions
        checks += [{'check': 'rule removed and gone', 'dpid': f['dpid'], 'ok': not found(f)} for f in remove]
        after = set(self.http('GET', self.args.ryu + '/stats/switches') or [])
        checks.append({'check': 'all switches still connected', 'ok': after == connected,
                       'detail': '%d/%d' % (len(after & connected), len(connected))})
        return checks

    # ------------------------------------------------------------------ run
    def run(self):
        run_id = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + uuid.uuid4().hex[:6]
        run_dir = self.data / 'runs' / run_id
        by = getattr(self.args, 'requested_by', None) or 'controller CLI'
        record = {'id': run_id, 'at': utc(), 'request': self.args.request, 'by': by, 'push_to_hardware': not self.args.no_prod,
                  'outcome': None, 'message': None, 'truth': None, 'ai': None, 'mcp_call': None, 'change': None, 'policy': None,
                  'pipeline': None, 'hardware': None, 'run_dir': str(run_dir)}
        self.data.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = open(self.data / '.lock', 'w')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            record.update(outcome='error', message='Another change is running; try again when it finishes.')
            return record
        try:
            self.current = {'id': run_id, 'request': self.args.request, 'by': by, 'pid': os.getpid(), 'started_at': record['at']}
            self.steps(record, run_dir)
        except Stop as stop:
            record.update(outcome=stop.outcome, message=str(stop))
        except Exception as exc:  # record every failure in the history, then report it
            record.update(outcome='error', message='%s: %s' % (type(exc).__name__, exc))
        finally:
            try:
                self.running_path.unlink()
            except FileNotFoundError:
                pass
            dump(run_dir / 'result.json', record)
            self.append_history(record)
            lock.close()
        return record

    def apply(self, pending_id):
        """Step 4 after a person said yes: re-read the network, then write the tested change to the switches."""
        approver = getattr(self.args, 'requested_by', None) or 'controller CLI'
        run_id = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + uuid.uuid4().hex[:6]
        record = {'id': run_id, 'at': utc(), 'request': None, 'by': approver, 'approved_by': approver,
                  'approval_of': pending_id, 'outcome': None, 'message': None, 'hardware': None}
        self.data.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = open(self.data / '.lock', 'w')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            record.update(outcome='error', message='Another change is running; try Apply again when it finishes.')
            return record
        try:
            pending = self.read_pending()
            if not pending or pending['id'] != pending_id:
                raise Stop('error', 'No change with id %s is waiting for approval (it was applied, discarded, '
                                    'replaced or expired); nothing was written.' % pending_id)
            original = next((h for h in self.history_entries() if h.get('id') == pending_id), {})
            for key in ('truth', 'ai', 'mcp_call', 'change', 'policy', 'pipeline', 'run_dir'):
                record[key] = original.get(key)
            record.update(request=pending['request'], by=pending['by'], push_to_hardware=True)
            self.current = {'id': run_id, 'request': pending['request'], 'by': approver, 'pid': os.getpid(),
                            'started_at': record['at']}
            if utc()[:19] >= pending['expires_at'][:19]:
                self.drop_pending('expired', approver, 'Not applied: the 10 minutes to Apply ran out. Ask again.')
                raise Stop('expired', 'The 10 minutes to Apply ran out at %s; nothing was written. Ask again.'
                           % pending['expires_at'])
            self.progress('collect')
            try:
                truth, _ = self.collect()
            except Exception as exc:  # keep the change waiting: Apply can be clicked again
                raise Stop('error', "Walker's analyst could not read the network (%s: %s); nothing was written. "
                                    'The change is still waiting; try Apply again.' % (type(exc).__name__, exc))
            records = json.loads(self.active_path.read_text()) if self.active_path.exists() else {}
            active = live_blocks(truth, records)
            if identities([e for rule in active.values() for e in rule['entries']]) != pending['existing']:
                self.drop_pending('stale', approver, 'Not applied: the B2 rules on the switches changed after the '
                                                     'pipeline tested this change.')
                raise Stop('stale', 'The B2 rules on the switches changed after the pipeline tested this change, '
                                    'so nothing was written. Ask again; the pipeline will test it on the current rules.')
            self.pending_path.unlink()
            self.progress('hardware')
            self.write(record, pending, truth, active)
        except Stop as stop:
            record.update(outcome=stop.outcome, message=str(stop))
        except Exception as exc:
            record.update(outcome='error', message='%s: %s' % (type(exc).__name__, exc))
        finally:
            try:
                self.running_path.unlink()
            except FileNotFoundError:
                pass
            if record.get('run_dir'):
                dump(Path(record['run_dir']) / 'apply-result.json', record)
            self.append_history(record)
            lock.close()
        return record

    def history_entries(self):
        entries = []
        if self.history.exists():
            for line in self.history.read_text().splitlines():
                try:
                    entries.append(json.loads(line))
                except ValueError:
                    pass
        return entries

    def write(self, record, change, truth, active):
        """Push a confirmed change, read it back, and remember the rules this runner now has on the switches."""
        flows, remove, removes, fid, intent = (change['flows'], change['remove'], change['removes'], change['flow_id'],
                                               change['intent'])
        for f in flows + remove:
            if f['cookie'] >> 48 != AI_COOKIE_PREFIX:
                raise Stop('error', 'Refusing a rule outside the AI cookie namespace')
        checks = self.push(flows, remove)
        record['hardware'] = {'controller': self.args.ryu, 'checks': checks,
                              'action': 'installed' if flows else 'removed', 'approved_by': record.get('approved_by')}
        added = [c for c in checks if c['check'] == 'rule installed and read back']
        gone = [c for c in checks if c['check'] == 'rule removed and gone']
        if all(c['ok'] for c in gone):
            for old in removes:
                active.pop(old, None)
        if flows and all(c['ok'] for c in added):
            kind = intent.get('action') or 'rules'
            active[fid] = {'kind': kind, 'cookie': flows[0]['cookie'], 'pair': [intent.get('src'), intent.get('dst')],
                           'entries': flows, 'entry': flows[0], 'intent': intent, 'request': change['request'],
                           'history_id': change['id'], 'installed_at': utc(), 'build': change.get('build'),
                           'jenkins_url': change.get('jenkins_url'), 'approved_by': record.get('approved_by'),
                           'switch_view': policy_view(kind, intent, flows, truth), 'undo': undo_hint(fid, intent)}
        dump(self.active_path, active)
        if not all(c['ok'] for c in checks):
            raise Stop('error', 'The hardware write could not be fully verified: %s'
                       % '; '.join(c['check'] for c in checks if not c['ok']))
        views = change['switch_view']
        where = ', '.join(sorted({v['switch'] for v in (views[:len(flows)] if flows else views)}))
        dropped = ' and removed %s' % ', '.join(removes) if flows and removes else ''
        who = ' Applied by %s.' % record['approved_by'] if record.get('approved_by') else ''
        if flows:
            record.update(outcome='installed', undo=undo_hint(fid, intent),
                          message='Pipeline passed (build #%s); %d rule%s installed on %s and read back%s.%s' % (
                              change.get('build'), len(flows), '' if len(flows) == 1 else 's', where, dropped, who))
        else:
            record.update(outcome='removed',
                          message='Pipeline passed (build #%s); %s removed from %s and confirmed gone.%s' % (
                              change.get('build'), ', '.join(removes), where, who))

    def steps(self, record, run_dir):
        # The pipeline builds its virtual network from the NSOT file; only its hash is used here, to confirm that.
        nsot_sha = hashlib.sha256(Path(self.args.nsot).read_bytes()).hexdigest()
        records = json.loads(self.active_path.read_text()) if self.active_path.exists() else {}
        run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        # Step 0: the source of truth, Walker's analyst, read now.
        self.progress('collect')
        try:
            truth, snapshot = self.collect()
        except Exception as exc:
            raise Stop('error', "Walker's analyst could not read the network (%s: %s); nothing was changed."
                       % (type(exc).__name__, exc))
        dump(run_dir / 'walker-snapshot.json', snapshot)
        dump(run_dir / 'truth.json', truth)
        record['truth'] = walker_view.summary(truth)
        # Existing policies are tracked live: the blocks on the switches now, from the same snapshot.
        active = live_blocks(truth, records)
        dump(self.active_path, active)
        registry = {fid: {'kind': rule['kind'], 'pair': rule['pair'], 'cookie': rule['cookie'],
                          'entries': [dict({k: e[k] for k in IDENTITY}, actions=e.get('actions') or [])
                                      for e in rule['entries']]} for fid, rule in active.items()}
        labels = {fid: dict(rule['intent'], rules=len(rule['entries'])) for fid, rule in active.items()}
        if not truth['hosts']:
            raise Stop('error', "Walker's analyst sees no hosts (DHCP app %s); nothing was changed."
                       % ('reports no clients' if truth['dhcp_available'] else 'not reachable'))
        inventory = ai_inventory(truth)
        dump(run_dir / 'owned-flows.json', registry)

        self.progress('ai')
        live = walker_view.for_ai(snapshot)  # the whole snapshot goes to the AI
        dump(run_dir / 'live-network-for-ai.json', live)
        ai, call, receipt = self.choose(run_dir, inventory, labels, run_dir / 'truth.json', run_dir / 'owned-flows.json', live)
        record['ai'] = ai
        if call is None:
            raise Stop('no_change', 'The AI made no tool call, so nothing was changed. It replied: ' + (ai['text'] or ''))
        record['mcp_call'] = call
        proposal = None if receipt.get('isError') else receipt['structuredContent']
        mcp_error = receipt['content'][0]['text'] if receipt.get('isError') else None
        flows, remove, removes, tests = [], [], [], []
        if proposal:
            if canonical_sha({k: v for k, v in proposal.items() if k != 'plan_sha256'}) != proposal['plan_sha256']:
                raise Stop('error', 'The MCP proposal does not match its own hash')
            if proposal['nsot_sha256'] != canonical_sha(truth):
                raise Stop('error', "The MCP proposal was made from a different snapshot than Walker's")
            fid, name = proposal['flow_id'], proposal['name']
            flows, remove, removes, tests = proposal['flows'], proposal['remove'], proposal['removes'], proposal['tests']
            if not flows and not remove:
                raise Stop('no_change', proposal.get('note') or 'Nothing needs to change.')
            if proposal['operation'] == 'delete_strict':
                intent = active[fid]['intent']
            else:
                intent = dict(proposal.get('intent') or {})
            for f in flows + remove:
                if f['cookie'] >> 48 != AI_COOKIE_PREFIX:
                    raise Stop('error', 'Refusing a rule outside the AI cookie namespace')
            record['change'] = {'operation': 'add' if flows else 'remove', 'kind': proposal['operation'], 'flow_id': fid,
                                'name': name, 'intent': intent, 'flows': flows, 'remove': remove, 'removes': removes,
                                # removed rules are shown as they are on the switch (with their actions)
                                'switch_view': [switch_view(f, truth) for f in flows] +
                                               [switch_view(e, truth) for old in removes for e in active[old]['entries']]}

        # Policy rules (code, not the AI) before anything is applied.
        self.progress('policy')
        policy = self.policy(call, proposal, truth, active, mcp_error)
        record['policy'] = policy
        if not policy['passed']:
            raise Stop('rejected', 'Rejected by the policy rules (%s); nothing was sent to the pipeline or the switches.'
                       % ', '.join(c['title'] for c in policy['checks'] if c['ok'] is False))
        if not proposal:  # not a policy rule: there is no rule to send (only possible with the NSOT check off)
            raise Stop('rejected', 'The MCP server could not build this change (%s); nothing was sent to the pipeline '
                       'or the switches.' % mcp_error)

        gateway = str(ipaddress.ip_interface(truth['router']['lan_ip']).ip)
        own = [t for t in tests if truth['hosts'].get(t['from'], {}).get('in_nsot', True)]
        covered = {t['from'] for t in own if t['to'] == gateway}
        # a host an owned block keeps off the gateway (and this change does not remove) is expected unreachable there
        cut_off = {(r.get('intent') or {}).get('src') for fid, r in active.items() if fid not in removes
                   and (r.get('intent') or {}).get('action') == 'block' and (r.get('intent') or {}).get('dst') == 'gateway'}
        candidate = {'name': name, 'intent': self.args.request,
                     'requested_by': 'B2 intent runner on the controller (%s), asked by %s' % (ai['resolved_model'], record['by']),
                     'flows': flows, 'remove': remove, 'existing': [e for rule in active.values() for e in rule['entries']],
                     # the change's own tests (reachable or unreachable), then every other live host the pipeline's
                     # virtual copy also has (it is built from the NSOT file) must still reach the gateway
                     'tests': ([{'from': h, 'to': gateway, 'expect': 'unreachable' if h in cut_off else 'reachable'}
                                for h in sorted(truth['hosts'])
                                if truth['hosts'][h].get('in_nsot', True) and h not in covered] + own)[:10]}
        dump(run_dir / 'candidate.json', candidate)

        # Step 3: the DevOps pipeline (about a minute).
        self.progress('pipeline')
        try:
            reply = self.http('POST', self.args.gate, candidate, timeout=1000)
        except urllib.error.HTTPError as exc:
            reply = {'error': exc.read().decode(errors='replace')[:500], 'http_status': exc.code}
        dump(run_dir / 'pipeline.json', reply)
        links = reply.get('links') or {}
        record['pipeline'] = {'passed': reply.get('passed'), 'verdict': reply.get('verdict'), 'build': reply.get('build'),
                              'jenkins_url': links.get('build'), 'console': links.get('console'),
                              'report': links.get('report'), 'summary': reply.get('summary'),
                              'stopped_at': reply.get('stopped_at'), 'failed_checks': reply.get('failed_checks'),
                              'checks': reply.get('checks'), 'duration_s': reply.get('duration_s'),
                              'error': reply.get('error') or reply.get('reason')}
        if reply.get('passed') is not True:
            raise Stop('blocked', 'The DevOps pipeline did not pass (%s), so the hardware was not touched.'
                       % (reply.get('summary') or reply.get('error') or reply.get('status') or 'no verdict'))
        identity = reply.get('identity') or {}
        if identity.get('candidate_sha256') != hashlib.sha256(json.dumps(candidate, sort_keys=True).encode()).hexdigest():
            raise Stop('error', 'The pipeline report is for a different change; the hardware was not touched.')
        if identity.get('nsot_sha256') != nsot_sha:
            raise Stop('error', 'The pipeline tested a different NSOT; the hardware was not touched.')
        if self.args.no_prod:
            raise Stop('tested_only', 'The pipeline passed. --no-prod was given, so the hardware was not touched.')

        # Step 4: a person confirms. Nothing touches the switches until Apply (B2 requires the confirmation).
        pending = {'id': record['id'], 'request': self.args.request, 'by': record['by'], 'at': utc(),
                   'expires_at': utc_in(APPROVAL_SECONDS), 'flow_id': fid, 'name': name, 'intent': intent,
                   'flows': flows, 'remove': remove, 'removes': removes, 'existing': identities(candidate['existing']),
                   'build': reply.get('build'), 'jenkins_url': links.get('build'),
                   'switch_view': record['change']['switch_view']}
        if self.read_pending():
            self.drop_pending('superseded', record['by'], 'Not applied: a newer request passed the pipeline and '
                                                          'is waiting instead.')
        temporary = self.data / 'pending.json.tmp'
        temporary.write_text(json.dumps(pending))
        os.replace(temporary, self.pending_path)
        record['approval'] = {'status': 'waiting', 'expires_at': pending['expires_at']}
        raise Stop('awaiting_approval', 'Pipeline passed (build #%s). Nothing is on the switches yet: click Apply to '
                   'push it, or Discard (from the controller: python3 -m tools.intent_change --apply %s). '
                   'It expires at %s.' % (reply.get('build'), record['id'], pending['expires_at']))


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument('request', nargs='?', default='', help='The change in plain words')
    cli.add_argument('--apply', metavar='ID', help='Confirm the change waiting for approval with this id')
    cli.add_argument('--no-prod', action='store_true', help='Run the AI and the pipeline, but do not touch the hardware')
    cli.add_argument('--model', help='Use only this model (default: sdn.env primary, then fallbacks)')
    cli.add_argument('--settings', default='/etc/sdn/sdn.env')
    cli.add_argument('--nsot', default='/etc/sdn/nsot.json', help='Only to confirm the pipeline tested this same file')
    cli.add_argument('--walker', default=walker_view.WALKER, help="Folder with Walker's ai_analyst.py (the source of truth)")
    cli.add_argument('--data', default='/var/lib/sdn/b2', help='History, active rules and per-run files')
    cli.add_argument('--gate', default=GATE)
    cli.add_argument('--ryu', default=RYU)
    cli.add_argument('--requested-by', help='Who asked (recorded in the history); default: controller CLI')
    args = cli.parse_args()
    if not args.apply and (not args.request.strip() or len(args.request) > 500):
        cli.error('the request must be 1-500 characters')
    os.umask(0o077)
    record = Runner(args).apply(args.apply) if args.apply else Runner(args).run()
    json.dump(record, sys.stdout, indent=2)
    print()
    return {'installed': 0, 'removed': 0, 'no_change': 0, 'tested_only': 0, 'awaiting_approval': 0,
            'blocked': 2, 'rejected': 2, 'expired': 2, 'stale': 2}.get(record['outcome'], 1)


if __name__ == '__main__':
    raise SystemExit(main())
