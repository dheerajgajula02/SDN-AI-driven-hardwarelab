"""User-requested, one-hour ICMP trace overlay for 1.1.1.1 only.

Adds only owned flows on verified data ports. Existing rules are never cleared.
No ARP flooding, management change, router change or AI execution is included.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import os
from pathlib import Path
import sys
import time
import urllib.parse
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from hardware_trace.collect import Collector
from hardware_trace.engine import PathEngine
from hardware_trace.flowcheck import crosscheck

COOKIE=0x444A49430001
PRIORITY=100
DESTINATION='1.1.1.1'
BASE='http://10.200.0.70:8080'
TTL=3600
TRANSIENT={'duration_sec','duration_nsec','packet_count','byte_count','length'}


def save(path,value):
    path=Path(path);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,'w') as f:json.dump(value,f,indent=2);f.write('\n')


def request(path,payload=None):
    raw=None if payload is None else json.dumps(payload).encode()
    req=urllib.request.Request(BASE+path,data=raw,headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=30) as response:
        body=response.read();return json.loads(body) if body else {'http_status':response.status}


def rows(data):return [r for group in data.values() for r in group]


def semantics(values):
    return sorted(json.dumps({k:v for k,v in r.items() if k not in TRANSIENT},sort_keys=True) for r in values)


def snapshot(nsot):
    paths={'connected':'/stats/switches'}
    paths.update({n+':'+kind:'/stats/'+kind+'/'+str(int(sw['dpid'],16)) for n,sw in nsot['switches'].items() for kind in ['flow','portdesc']})
    with ThreadPoolExecutor(max_workers=5) as pool:
        futures={k:pool.submit(request,p) for k,p in paths.items()}
        return {k:f.result() for k,f in futures.items()}


def traces(nsot,destination=DESTINATION):
    # One ordinary-Python collection verifies all sources without issuing a
    # burst of nested collection requests to Ryu's trace application.
    state=Collector(nsot,Path('/etc/sdn/devices')).collect(True)
    results={}
    for name in nsot['switches']:
        result=PathEngine(nsot,state).plan(name,destination)
        first=next(h for h in result['hops'] if h['kind']=='switch')
        candidates=[p['port_no'] for p in state['switches'][name]['ports']
                    if p['port_no'] in nsot['switches'][name]['openflow_ports'].values()
                    and p['port_no']!=first['out_port']
                    and not(p['config']&(1|4|32) or p['state']&(1|2))]
        assert candidates,name+' has no verified alternate data ingress for this example'
        packet={'in_port':min(candidates)}
        result['example_packet']=packet
        result['flow_validation']=crosscheck(nsot,state,result,packet)
        results[name]=result
    return results


def plan_rules(nsot,before,paths):
    assert sorted(before['connected'])==sorted(int(sw['dpid'],16) for sw in nsot['switches'].values()),'A datapath is absent'
    plans=[];distance={name:len(t['nodes'])-1 for name,t in paths.items()}
    distance[nsot['router']['name']]=0
    for n,sw in nsot['switches'].items():
        assert sw['mgmt_ip'] in {'10.200.0.'+str(i) for i in range(60,71)}
        trace=paths[n];assert trace['status']=='boundary_reached' and trace['lab_path_complete'],n+' lacks verified router path'
        first=trace['hops'][0];assert first['name']==n and first['kind']=='switch'
        assert trace['example_packet']['in_port']!=first['out_port']
        interface,port=first['out_interface'],first['out_port']
        assert interface in sw['data_interfaces'] and interface!=sw['management_interface']
        assert sw['openflow_ports'][interface]==port and port<0xffffff00
        desc=next(r for r in rows(before[n+':portdesc']) if r['port_no']==port)
        assert not(desc['config']&(1|4|32) or desc['state']&(1|2)),n+' data egress is down'
        peer=trace['nodes'][1];assert distance[peer]<distance[n],'Output graph would not progress toward router'
        existing=rows(before[n+':flow']);assert not any(r.get('cookie')==COOKIE for r in existing),'Owned cookie already exists; verify existing overlay instead'
        # Positive-priority pre-existing IPv4/unknown-protocol rules may overlap.
        # Current DHCP/DNS rules are protocol-disjoint and remain untouched.
        for r in existing:
            match=r.get('match',{});proto=match.get('ip_proto',match.get('nw_proto'))
            eth=match.get('eth_type',match.get('dl_type'))
            if r.get('priority',0)>0 and eth in [None,2048] and proto not in [6,17]:
                raise ValueError(n+' has a potentially overlapping existing rule; no writes made')
        table=100 if sw['driver']=='procurve' else 0
        if table==100:
            assert any(r.get('table_id')==0 and r.get('match')=={} and r.get('actions')==['GOTO_TABLE:100'] for r in existing),'HP pipeline changed'
        rule={'dpid':int(sw['dpid'],16),'cookie':COOKIE,'table_id':table,'priority':PRIORITY,
              'idle_timeout':0,'hard_timeout':TTL,
              'match':{'eth_type':2048,'ip_proto':1,'ipv4_dst':DESTINATION},
              'actions':[{'type':'OUTPUT','port':port}]}
        plans.append({'switch':n,'interface':interface,'next_hop':peer,'rule':rule})
    return plans


def remove_owned(plans):
    outcomes=[]
    for p in reversed(plans):
        rule=p['rule'];assert rule['cookie']==COOKIE and rule['priority']==PRIORITY
        payload={k:rule[k] for k in ['dpid','cookie','table_id','priority','match']}
        payload['cookie_mask']=0xffffffffffffffff
        try:result=request('/stats/flowentry/delete_strict',payload);outcomes.append({'switch':p['switch'],'ok':True,'response':result})
        except Exception as e:outcomes.append({'switch':p['switch'],'ok':False,'error':str(e)})
    return outcomes


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--remove',type=Path,help='Remove only exact owned flows from a previously saved manifest')
    args=parser.parse_args();os.umask(0o077)
    if args.apply and args.remove:parser.error('Choose apply or remove')
    nsot=json.loads(Path('/etc/sdn/nsot.json').read_text())
    if args.remove:
        source=args.remove.resolve()
        if not source.is_relative_to(Path('/var/lib/sdn/trace/icmp-tests')):parser.error('Manifest must stay in the controller trace project')
        data=json.loads(source.read_text())
        for p in data['plans']:
            sw=nsot['switches'][p['switch']]
            assert p['rule']['dpid']==int(sw['dpid'],16) and p['rule']['match']=={'eth_type':2048,'ip_proto':1,'ipv4_dst':DESTINATION}
            assert p['rule']['table_id']==(100 if sw['driver']=='procurve' else 0)
        result=remove_owned(data['plans']);save(source.parent/'removed.json',result);print(json.dumps(result));return 0 if all(x['ok'] for x in result) else 1
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    root=Path('/var/lib/sdn/trace/icmp-tests')/stamp;root.mkdir(mode=0o700,parents=True)
    before=snapshot(nsot);save(root/'before.json',before)
    path_before=traces(nsot);save(root/'traces-before.json',path_before)
    plans=plan_rules(nsot,before,path_before)
    manifest={'requested_by_user':True,'purpose':'One-hour ICMP trace test to 1.1.1.1; no reverse/ARP/general forwarding',
              'created_at':stamp,'cookie':COOKIE,'hard_timeout':TTL,'plans':plans,'applied':False}
    save(root/'manifest.json',manifest)
    print(json.dumps({'planned':str(root),'rules':len(plans),'apply':args.apply}),flush=True)
    if not args.apply:return 0
    attempted=[]
    try:
        for plan in plans:
            attempted.append(plan)
            response=request('/stats/flowentry/add',plan['rule'])
            save(root/(plan['switch']+'-add.json'),response)
        deadline=time.monotonic()+12
        while True:
            after=snapshot(nsot)
            if all(len([r for r in rows(after[p['switch']+':flow']) if r.get('cookie')==COOKIE])==1 for p in plans):break
            if time.monotonic()>deadline:raise RuntimeError('An owned flow did not appear in read-back')
            time.sleep(.5)
        save(root/'after.json',after)
        checks={}
        for p in plans:
            n=p['switch'];owned=[r for r in rows(after[n+':flow']) if r.get('cookie')==COOKIE]
            assert owned[0]['table_id']==p['rule']['table_id'] and owned[0]['priority']==PRIORITY and owned[0]['hard_timeout']==TTL
            assert owned[0]['actions']==['OUTPUT:'+str(p['rule']['actions'][0]['port'])]
            assert semantics([r for r in rows(after[n+':flow']) if r.get('cookie')!=COOKIE])==semantics(rows(before[n+':flow'])),n+' existing flow changed'
            fields=['port_no','name','config','state']
            port_key=lambda data:sorted(json.dumps({k:r.get(k) for k in fields},sort_keys=True) for r in rows(data))
            assert port_key(before[n+':portdesc'])==port_key(after[n+':portdesc']),n+' port state changed'
            checks[n]={'table':owned[0]['table_id'],'port':p['rule']['actions'][0]['port'],'existing_rules_preserved':True,'ports_unchanged':True}
        after_paths=traces(nsot);save(root/'traces-after.json',after_paths)
        for n,data in after_paths.items():
            assert data['flow_validation']['status']=='matches',n+': '+json.dumps(data['flow_validation']['first_issue'])
            assert data['forwarding_verified'] is False and data['flow_validation']['packet_delivery_verified'] is False
            assert data['nodes']==path_before[n]['nodes'],n+' path changed during verification'
        query=urllib.parse.urlencode({'src':'ovs1','dst':DESTINATION,'packet':json.dumps(after_paths['ovs1']['example_packet'])})
        live=request('/lab9/trace?'+query);save(root/'live-rest-trace.json',live)
        assert live['flow_validation']['status']=='matches','Live Ryu trace does not agree with read-back'
        negative=traces(nsot,'8.8.8.8')['ovs1'];save(root/'other-destination.json',negative)
        assert negative['flow_validation']['status']=='drop','Rules unexpectedly widened to another destination'
        assert sorted(after['connected'])==sorted(before['connected'])
        manifest.update(applied=True,installed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        approximate_expires_at=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=TTL)).isoformat())
        save(root/'manifest.json',manifest)
        result={'verified_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'manifest':str(root/'manifest.json'),
                'destination':DESTINATION,'cookie':COOKIE,'hard_timeout':TTL,'switches':checks,
                'all_five_traces_match':True,'existing_rules_preserved':True,'management_and_port_configuration_changed':False,
                'all_five_datapaths_connected':True,'other_destination_still_drops':True,
                'packet_delivery_verified':False,'reverse_path_installed':False,'arp_forwarding_installed':False}
        result['example_packets']={n:t['example_packet'] for n,t in after_paths.items()}
        save(root/'verification.json',result);print(json.dumps(result,indent=2));return 0
    except Exception as exc:
        rollback=remove_owned(attempted);save(root/'rollback.json',rollback)
        save(root/'failure.json',{'error_type':type(exc).__name__,'detail':str(exc),'rollback':rollback})
        print(json.dumps({'failed':str(exc),'rollback':rollback,'evidence':str(root)}));return 1

if __name__=='__main__':raise SystemExit(main())
