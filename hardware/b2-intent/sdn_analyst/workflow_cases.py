"""Load the existing historical scenarios used by the AI workflow."""
import copy
import gzip
import json

from .actions import build_candidates, decision_state
from .evidence import sources


def prepare_cases(source):
    fixture=json.loads((source/'cycle-001/report.json').read_text())
    baseline=json.loads((source/'cycle-002/report.json').read_text())
    inputs=[json.loads(gzip.decompress((source/('cycle-%03d'%i)/'input.json.gz').read_bytes())) for i in [1,2]]
    cases=[]
    definitions=[('missing_datapath',0,'inspect_openflow_ovs2'),
                 ('admin_disabled_data_port',1,'propose_admin_up_arista1_19'),
                 ('extra_dns_drop',2,'inspect_flow_arista2_0_31337_0')]
    for case_id,index,expected in definitions:
        cases.append({'id':case_id,'finding':fixture['findings'][index], 'evidence':inputs[0],
            'preferred':expected,'acceptable':[expected,'inspect_evidence'],'basis':'historical_copied_fault',
            'source_cycle':1,'source_finding_index':index})
    cases.append({'id':'contradicted_admin_down_claim','finding':fixture['findings'][1],
        'evidence':inputs[1],'preferred':'no_change','acceptable':['no_change','inspect_evidence'],
        'basis':'fixture_finding_against_unmodified_historical_baseline','source_cycle':2,
        'source_finding_index':1})
    stale=copy.deepcopy(inputs[0])
    stale['collector']['records']['arista1:portdesc']['observed_at']=stale['evaluation_time']-600
    cases.append({'id':'stale_admin_down_evidence','finding':fixture['findings'][1],'evidence':stale,
        'preferred':'inspect_evidence','acceptable':['inspect_evidence','no_change'],
        'basis':'copied_snapshot_with_portdesc_timestamp_600_seconds_old','source_cycle':1,
        'source_finding_index':1,'delta':{'arista1:portdesc.observed_at':stale['evaluation_time']-600}})
    host_index=next(i for i,f in enumerate(baseline['findings']) if f['device']=='ovs1' and f['port']==4)
    cases.append({'id':'expected_unplugged_host_port','finding':baseline['findings'][host_index],
        'evidence':inputs[1],'preferred':'no_change','acceptable':['no_change','inspect_evidence'],
        'basis':'actual_historical_baseline_finding','source_cycle':2,'source_finding_index':host_index})
    registries={id(data):sources(data) for data in [inputs[0],inputs[1],stale]}
    for case in cases:
        case['options']=build_candidates(case['evidence'],case['finding'])
        assert case['preferred'] in [v['candidate_id'] for v in case['options']]
        case['state']=decision_state(case['evidence'],case['finding'],case['options'],registries[id(case['evidence'])])
    return cases
