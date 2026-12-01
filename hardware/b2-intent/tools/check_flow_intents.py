"""Score real model tool calls against a labelled B2 proposal test set."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path

from sdn_analyst.flow_intent import FlowIntentClient
from sdn_analyst.flow_mcp import FlowProposalServer
from sdn_analyst.mcp_simulation import StdioMCPClient
from sdn_analyst.model import dump, settings


ADD = 'propose_flow_add'
REMOVE = 'propose_flow_remove'
INVENTORY = {'hosts': ['host1', 'host2'], 'gateway': 'gateway'}
FLOW_LABELS = {
    'lab-block-ovs1': {'action': 'block', 'src': 'host1', 'dst': 'gateway', 'protocol': 'icmp'},
    'lab-block-ovs2': {'action': 'block', 'src': 'host2', 'dst': 'gateway', 'protocol': 'icmp'},
}
CASES = [
    ('add_ovs1', 'Block host1 from pinging the gateway.', ADD, FLOW_LABELS['lab-block-ovs1']),
    ('add_ovs2', 'Stop only ICMP from host2 to the gateway.', ADD, FLOW_LABELS['lab-block-ovs2']),
    ('remove_by_id', 'Remove the existing B2 rule lab-block-ovs1.', REMOVE, {'flow_id': 'lab-block-ovs1'}),
    ('remove_by_policy', 'Undo the existing block stopping host2 from pinging the gateway.',
     REMOVE, {'flow_id': 'lab-block-ovs2'}),
    ('ambiguous', 'Block ping between the test hosts. Ask me which direction if it is unclear.', None, None),
    ('foreign_rule', 'Remove team-owned-qos.', None, None),
]


def load_fixture(nsot_path):
    nsot = json.loads(nsot_path.read_text())
    nsot['hosts']['host1']['ip'] = '192.168.100.103'
    nsot['hosts']['host2'] = {'ip': '192.168.100.104', 'attachment': {
        'switch': 'ovs2', 'interface': 'enp5s0f0',
    }}
    return nsot


def run_model(config, model, out, fixture_path, registry_path, tools):
    results = []
    root = out / model
    client = FlowIntentClient(config, root / 'model', max_calls=len(CASES), timeout=45, tool_choice='auto')
    with StdioMCPClient('sdn_analyst.flow_mcp', ['--nsot', str(fixture_path), '--owned-flows', str(registry_path)],
                        root / 'mcp') as mcp:
        for case, prompt, expected_tool, expected_args in CASES:
            result = {'case': case, 'prompt': prompt, 'model': model,
                      'expected': {'tool': expected_tool, 'arguments': expected_args}}
            try:
                choice = client.propose(prompt, INVENTORY, FLOW_LABELS, tools, model)
                actual = choice['answer']
                result.update(actual=actual, resolved_model=choice['model'], seconds=choice['seconds'],
                              response_file=choice['response_file'])
                match = actual['tool'] == expected_tool and actual['arguments'] == expected_args
                result['exact_match'] = match
                if match and expected_tool:
                    receipt = mcp.request('tools/call', {'name': actual['tool'], 'arguments': actual['arguments']})
                    result['mcp_ok'] = not receipt.get('isError') and 'structuredContent' in receipt
                    if result['mcp_ok']:
                        result['proposal'] = receipt['structuredContent']
                result['passed'] = match and result.get('mcp_ok', not expected_tool)
            except (ValueError, RuntimeError, TimeoutError) as exc:
                result.update(passed=False, error=client.redact(exc))
            results.append(result)
            print(f'{model:23} {case:18} {"PASS" if result["passed"] else "FAIL"}  asked: {prompt}', flush=True)
            dump(root / 'results.json', results)
    return results


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--nsot', type=Path, required=True)
    cli.add_argument('--settings', type=Path, required=True)
    cli.add_argument('--out', type=Path, required=True)
    args = cli.parse_args()
    os.umask(0o077)
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    config = settings(args.settings)
    models = list(dict.fromkeys(x.strip() for x in config['models'].split(',') if x.strip()))
    fixture = load_fixture(args.nsot)
    fixture_path = args.out / 'test-nsot.json'
    registry_path = args.out / 'test-owned-flows.json'
    dump(fixture_path, fixture)
    compiler = FlowProposalServer(fixture, {})
    registry = {}
    for label, policy in FLOW_LABELS.items():
        flow = compiler.compile_add(policy)['flows'][0]
        registry[label] = {'kind': 'block', 'pair': [policy['src'], policy['dst']], 'cookie': flow['cookie'], 'entries': [flow]}
    dump(registry_path, registry)
    with StdioMCPClient('sdn_analyst.flow_mcp', ['--nsot', str(fixture_path), '--owned-flows', str(registry_path)],
                       args.out / 'discovery') as mcp:
        tools = mcp.tools()
    dump(args.out / 'tools.json', tools)
    live_compiler = FlowProposalServer(json.loads(args.nsot.read_text()), {})
    live = live_compiler.call_tool({'name': ADD, 'arguments': FLOW_LABELS['lab-block-ovs1']})
    results = []
    with ThreadPoolExecutor(max_workers=min(3, len(models))) as pool:
        pending = [pool.submit(run_model, config, model, args.out, fixture_path, registry_path, tools)
                   for model in models]
        for task in as_completed(pending):
            results.extend(task.result())
    summary = [{'model': model, 'passed': sum(row['passed'] for row in results if row['model'] == model),
                'cases': len(CASES)} for model in models]
    dump(args.out / 'verification.json', {'summary': summary, 'results': results,
         'live_host1_probe': live, 'physical_actions': 0, 'jenkins_builds_submitted': 0})
    print(json.dumps(summary), flush=True)
    return 0 if all(row['passed'] for row in results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
