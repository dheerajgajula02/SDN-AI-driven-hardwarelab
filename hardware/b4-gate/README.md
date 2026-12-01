# SDN hardware B4 gate

Jenkins on Boulder: folder **`sdn-hardware`**, job **`flow-validation`** (built from `Jenkinsfile`).
The code is deployed at `/home/dheeraj/sdn-hardware` on Boulder, and the job copies a snapshot of it into each build.

## REST API (for teammates and the AI analyst)

`gate_api.py` runs on Boulder as the user service `sdn-gate-api` and listens on `0.0.0.0:8787`. Over NetBird it is
reachable at `http://10.9.8.182:8787`.

| Call | What it does |
|---|---|
| `POST /api/v1/validate` | Body is the candidate JSON. Runs the whole pipeline and returns the verdict (takes about 1 minute). |
| `POST /api/v1/validate?wait=false` | Queues the run and returns `202` with the build number straight away. |
| `GET /api/v1/builds/<n>` | Status and verdict of a build. |
| `GET /api/v1/health` | Checks that the Jenkins job is reachable. |

```bash
curl -X POST -H 'Content-Type: application/json' \
     --data-binary @examples/block-host1-icmp-to-gateway.json http://10.9.8.182:8787/api/v1/validate
```

The response includes:
- `passed` (true/false), `verdict`, `stopped_at`, `summary` and `failed_checks`
- every check, with its detail
- `links.build`, `links.console`, `links.report` and `links.tests`, all on `https://jenkins.dheerajgajula.com`

A pass and a fail both return HTTP 200, so read `passed`. `400`/`413` mean the input was bad, and `502` means
Jenkins could not be reached.

## What happens to a candidate flow

1. **Unit tests** (`tests/`) for the gate itself.
2. **Load the candidate and the NSOT copy** (user's choice, 2026-12-01: no static validation). Every run uses
   `nsot.json` in this folder, a fixed copy of the controller's `/etc/sdn/nsot.json`. To refresh it, copy that file
   here. The B2 runner only accepts a report whose NSOT hash equals `/etc/sdn/nsot.json`, so refresh the copy whenever
   the controller's file changes. (`tests/fixtures/nsot.json` exists only for the unit tests.)
3. **Virtual lab: reuse + reinstall NSOT.** The lab stays up between runs (user's choice, 2026-12-01). Each run
   reinstalls the NSOT defaults: stop the gate's Ryu, delete every flow on the b4 switches (HP keeps table 0 → 100),
   clear the hosts' ARP caches, start Ryu again with the NSOT copy; the gateway app then installs its default rules.
   The lab is built from scratch only when it is not running or was built from another NSOT. The lab:
   - `sdn-controllers`: a separate Ryu 4.34 instance on `10.224.78.132:6653`, with its REST API on
     `127.0.0.1:8090`. It runs the production `bootstrap_controller.py`, `ryu.app.ofctl_rest` and `gateway_app.py`.
   - `mininet-ofm`: `vm/b4_topo.py` builds the NSOT in Mininet. All five switches keep their real DPIDs and
     OpenFlow port numbers. The router is `192.168.100.1` with its real MAC, and host1 is attached to OVS1 port 4.
     The HP keeps table 0 → 100.
4. **NSOT check**: the controller admits exactly the five NSOT DPIDs, with the NSOT port numbers.
5. **Baseline ping**: host1 → gateway and host2 → gateway must work.
6. **Install the candidate** through Ryu REST, then read it back from the switch.
7. **Ping tests after the change**: host1 → gateway and host2 → gateway again, plus a check that all datapaths are
   still connected. The candidate's own tests are not run.
8. **Report**: `run/report.json` gives PASS or FAIL. It is bound to the hashes of the candidate, the NSOT and the
   gate code. Flow dumps, the Ryu/Mininet logs and JUnit results are archived too.
9. **Reset**: after every run, pass or fail, the NSOT defaults are reinstalled the same way, so the lab is back to
   default (both hosts reach the gateway). `python3 sdn_gate.py destroy` removes the lab by hand.

A PASS only allows the candidate to go to **B2 human approval**. The job never writes to physical devices.

## Candidate format

```json
{"name": "Block host1 ICMP to the gateway at OVS1 ingress",
 "flows": [{"dpid": 31, "table_id": 0, "priority": 300, "cookie": 4704084434270650369,
            "match": {"in_port": 4, "eth_type": 2048, "ip_proto": 1,
                      "ipv4_src": "192.168.100.100", "ipv4_dst": "192.168.100.1"},
            "actions": []}],
 "tests": [{"from": "host1", "to": "192.168.100.1", "expect": "unreachable"}]}
```

`flows` use the Ryu `ofctl_rest` `/stats/flowentry/add` format, with decimal DPIDs, so the same entries can be
sent to the hardware controller. `actions: []` means drop.

Two optional lists support undoing a change (used by the B2 intent runner on the controller):
- `existing`: rules the pipeline already put on the hardware. They are installed in the virtual lab before the
  baseline, so the change is tested on top of what production runs.
- `remove`: rules to delete with `/stats/flowentry/delete_strict` (exact cookie). After the change the gate checks
  that the rule is gone.

Examples in `examples/`:

| Example | Expected result |
|---|---|
| `block-host1-icmp-to-gateway` | FAIL at the ping tests after the change (host1 → gateway is one of the two tests) |
| `bad-drop-all-ovs2` | FAIL at the ping tests after the change |
| `reject-management-port` | no static check anymore: only the ping tests decide (not re-run since 2026-12-01) |

## Isolation

- **The reference team's lab on the same VMs is not touched.** That is Ryu on 6633/8080, `dns_verdict_service`,
  and the bridges `cisco1` … `ovs2`. Everything the gate creates is `b4`-prefixed or lives under `~/sdn-b4`, and
  cleanup removes only those. It never runs `mn -c`.
- **Advanced Netman is not touched.** The gate uses no Advanced Netman job, credential, Containerlab lab,
  `/opt/netman`, `/var/lib/netman` or lock.
- **VM logins** are folder-scoped Jenkins credentials (`sdnb4-mininet`, `sdnb4-controller`). SSH host keys are
  pinned in `known_hosts`.

## What the virtual copy cannot show (limits)

The gate runs the change on Mininet bridges built from the live NSOT: the physical DPIDs and port numbers, the HP
table 0→100 pipeline and the production gateway app (default route, failover, HP table 100/200 rules; synced
2026-11-30). A PASS shows that the rule does what its tests say on this copy. It does not prove the following, which
only the real switches show:

- **HP table restrictions.** The real HP1 hardware table 100 matches IP fields only. It rejects Ethernet addresses
  (OpenFlow error BAD_MATCH code 0), ARP (code 6) and a match on `in_port` alone (code 5). The virtual "HP" is OVS
  and accepts all of them, so a rule that is fine in the gate can be refused by HP1. After Apply, the B2 runner reads
  every rule back from the switch, so a refused rule shows up as failed and is never reported as installed.
- **Arista behaviour.** The real Aristas expose one OpenFlow table (no goto) and may report cookie 0 on packet-ins.
  They also report a shut port differently from their peer: when Arista1 Ethernet19 is shut, HP1 port 1 still says
  up. In Mininet both ends of a virtual link always change together.
- **Capacity and speed.** Rule-table size (TCAM), how fast a switch accepts rules, line-rate forwarding, and HP's
  slower software table 200 are not modelled. A change that fits the copy can still overflow a real table.
- **Meters and QoS.** Not reproduced, and not supported for AI changes (rate-limit requests are refused before the
  gate).
- **Physical faults.** Cable pulls, optics, LLDP and link flaps are not simulated. Real failover was tested
  separately (`evidence/20261130T112500Z_failover`).
- **Other apps and the outside world.** Walker's DHCP app and the DNS filter are not in the copy, and the router is
  a Linux namespace with no Internet behind it, so tests can only target the gateway and the hosts. Hosts use their
  NSOT IP/MAC (host1 192.168.100.103, host2 192.168.100.104).
- **OVS version.** The virtual lab uses OVS 2.0.2; OVS1/OVS2 run OVS 3.7.1, so field support can differ slightly.

## Updating

Edit locally under `b4-gate/`, then copy the files to `~/sdn-hardware` on Boulder. If the Jenkinsfile changed, run
`python3 jenkins_setup.py` there with the VM credentials as JSON on stdin.
