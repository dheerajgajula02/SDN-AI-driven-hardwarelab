"""Bounded system-Python worker for the UI's simulated action workflow."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

APP=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(APP));sys.path.insert(0,str(APP.parent/'ui'))
from sdn_ui.ai_store import ActionStore,canonical,fingerprint
from sdn_analyst.paths import Layout
from sdn_analyst.actions import validate_bundle
from sdn_analyst.jev import JevClient,configuration
from sdn_analyst.model import dump, model_order, settings
from sdn_analyst.native_selection import NativeClient,native_tools
from sdn_analyst.simulation import simulate
from sdn_analyst.workflow_cases import prepare_cases

CASES=['missing_datapath','admin_disabled_data_port','extra_dns_drop','contradicted_admin_down_claim',
       'stale_admin_down_evidence','expected_unplugged_host_port']


def execute(store,job,root):
    value=store.claim(job)
    # Recheck the exact saved scenario/catalogue; no fresh hardware claim is made.
    context=json.loads((root/'context.json').read_text())
    assert value['state_sha256']==fingerprint(context['state'])
    plan=validate_bundle(value['plan'],context['candidates'])
    if value['selector']=='mcp':
        from sdn_analyst.mcp_simulation import MCPClient
        with MCPClient(context['candidates'],root/'execution-mcp') as mcp:
            receipt=mcp.call(plan)
        receipt['transport']='mcp_stdio'
    else:
        receipt=simulate(plan);receipt['transport']='local_function'
    receipt.update(revalidation='Exact captured scenario and offered bundle; no current-device execution',
                   historical_scenario=True)
    return store.finish(job,receipt)


def select(store,job,root,project):
    value=store.get(job)
    if value['status']!='selecting':raise ValueError('Selection is not active')
    cases=prepare_cases(Layout(project).runs/'20261115T191033Z-jev-selection')
    case=next(c for c in cases if c['id']==value['case'])
    state,options=case['state'],case['options']
    dump(root/'context.json',{'state':state,'candidates':options})
    cfg=settings(Layout(project).env);deadline=time.monotonic()+90
    if value['selector']=='jev':
        client=JevClient(configuration(Layout(project).env),root/'selection-jev',max_calls=2,deadline=deadline)
        result=client.choose(state,options,'workflow/'+job)
    else:
        if value['mode']!='auto':raise ValueError('MCP is only selectable in AUTO')
        from sdn_analyst.mcp_simulation import MCPClient
        with MCPClient(options,root/'selection-mcp') as mcp:
            listed=mcp.tools()
            expected=native_tools(options)
            assert [t['name'] for t in listed]==[t['function']['name'] for t in expected]
            assert [t['inputSchema'] for t in listed]==[t['function']['parameters'] for t in expected]
            routes = model_order(cfg)
            per_model_timeout = max(0.1, (deadline - time.monotonic()) / len(routes))
            client = NativeClient(
                cfg, root / 'selection-native', max_calls=len(routes),
                timeout=per_model_timeout, deadline=deadline, tool_choice='auto',
            )
            result = None
            attempts = []
            for role, model in routes:
                try:
                    result = client.choose(state, options, 'workflow/' + job, model)
                    result['role'] = role
                    break
                except Exception as exc:
                    attempts.append({'role': role, 'model': model, 'detail': client.redact(exc)})
                    if client.stop.is_set():
                        break
            dump(root / 'native-attempts.json', attempts)
            if result is None:
                raise RuntimeError('No validated function choice from the configured models')
    chosen=next(c for c in options if c['candidate_id']==result['answer']['choice'])
    plan=validate_bundle(chosen,options)
    public_model={'name':result['model'],'choice':result['answer']['choice'],
                  'confidence':result['answer'].get('confidence'),'role':result.get('role','jev')}
    dump(root/'selection-result.json',result)
    value=store.selected(job,plan,[validate_bundle(c,options) for c in options],fingerprint(state),public_model,
        {'scenario':case['id'],'captured_at':state.get('captured_at'),'historical':True,'description':case['basis']})
    if value['status']=='ready_auto':return execute(store,job,root)
    return value


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state',type=Path,required=True);parser.add_argument('--job',required=True)
    parser.add_argument('--operation',choices=['select','execute'],required=True)
    parser.add_argument('--project',type=Path,default=None,help='test layout root')
    args=parser.parse_args()
    if len(args.job)!=32 or any(c not in '0123456789abcdef' for c in args.job):raise ValueError('Invalid job ID')
    store=ActionStore(args.state);root=args.state/'jobs'/args.job;root.mkdir(mode=0o700,parents=True,exist_ok=True)
    try:
        result=select(store,args.job,root,args.project) if args.operation=='select' else execute(store,args.job,root)
        dump(root/'final.json',result)
    except Exception as exc:
        detail=str(exc)
        try:
            cfg=settings(Layout(args.project).env)
            for k in ['api-key','jev-api-key']:
                if cfg.get(k):detail=detail.replace(cfg[k],'[REDACTED]')
        except Exception:detail=type(exc).__name__
        store.fail(args.job,detail);dump(root/'failure.json',{'error_type':type(exc).__name__,'detail':detail})
        return 1
    return 0

if __name__=='__main__':raise SystemExit(main())
