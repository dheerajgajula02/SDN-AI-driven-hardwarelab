"""Owned, static IPv4 HTTP/HTTPS test rules for the confirmed OVS1 host."""
import argparse
import datetime
import json
from pathlib import Path
import sys
import time
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.path.insert(0,'/opt/sdn/controller/trace')
from hardware_trace.collect import Collector
from hardware_trace.engine import PathEngine

COOKIE=0x444A57420001
BASE='http://10.200.0.70:8080'
HOST='192.168.100.100'
PRIORITY=110
TRANSIENT={'duration_sec','duration_nsec','packet_count','byte_count','length'}


def get(path,payload=None):
    req=urllib.request.Request(BASE+path,data=json.dumps(payload).encode() if payload is not None else None,headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=8) as r:
        body=r.read();return json.loads(body) if body else {'status':r.status}


def save(path,value):
    path.parent.mkdir(parents=True,mode=0o700,exist_ok=True);path.write_text(json.dumps(value,indent=2)+'\n');path.chmod(0o600)


def plan(nsot,state,binding):
    assert binding['ip']==HOST and binding['dpid']==31 and binding['port']==4
    path=PathEngine(nsot,state).plan('ovs1','router')
    assert path['nodes']==['ovs1','ovs2','arista2','internet_router'],'Primary path is not available'
    hops=[h for h in path['hops'] if h['kind']=='switch'];rules=[]
    for index,hop in enumerate(hops):
        name=hop['name'];sw=nsot['switches'][name];ingress=4 if index==0 else hop['in_port'];output=hop['out_port']
        assert sw['driver'] in ('ovs','eos') and ingress!=output
        assert ingress in sw['openflow_ports'].values() and output in sw['openflow_ports'].values()
        assert sw['management_interface'] not in [hop['out_interface']]
        for port in [80,443]:
            for i,o,fields in [
                (ingress,output,{'ipv4_src':HOST,'tcp_dst':port,'eth_src':binding['mac'],'eth_dst':nsot['router']['data_mac']}),
                (output,ingress,{'ipv4_dst':HOST,'tcp_src':port,'eth_src':nsot['router']['data_mac'],'eth_dst':binding['mac']})]:
                rules.append({'dpid':int(sw['dpid'],16),'cookie':COOKIE,'table_id':0,'priority':PRIORITY,'idle_timeout':0,'hard_timeout':0,
                    'match':{'in_port':i,'eth_type':2048,'ip_proto':6,**fields},'actions':[{'type':'OUTPUT','port':o}]})
    return rules,path


def remove(rules):
    results=[]
    for rule in reversed(rules):
        assert rule['cookie']==COOKIE and rule['priority']==PRIORITY and rule['table_id']==0
        payload={k:rule[k] for k in ['dpid','cookie','table_id','priority','match']};payload['cookie_mask']=0xffffffffffffffff
        results.append(get('/stats/flowentry/delete_strict',payload))
    return results


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--apply',action='store_true');parser.add_argument('--remove',type=Path);args=parser.parse_args()
    root=Path('/var/lib/sdn/dns')
    if args.remove:
        source=args.remove.resolve();assert source.is_relative_to(root/'web-tests')
        data=json.loads(source.read_text());save(source.parent/'removed.json',remove(data['rules']));return
    n=json.loads(Path('/etc/sdn/nsot.json').read_text())
    state=Collector(n,Path('/etc/sdn/devices')).collect(True)
    binding=next(h for h in get('/dj/gateway/status')['hosts'] if h['ip']==HOST)
    rules,path=plan(n,state,binding)
    before={name:sw['flows'] for name,sw in state['switches'].items()}
    assert not any(r.get('cookie')==COOKIE for values in before.values() for r in values),'Owned web rules already exist; verify instead'
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ');folder=root/'web-tests'/stamp
    manifest={'host':binding,'path':path['nodes'],'cookie':COOKIE,'priority':PRIORITY,'rules':rules,'applied':False,'protocols':'IPv4 TCP 80/443 only','expiry':'none; strict removal by manifest'}
    save(folder/'manifest.json',manifest);save(folder/'before.json',before)
    print(json.dumps({'plan':str(folder),'rules':len(rules),'apply':args.apply}),flush=True)
    if not args.apply:return
    attempted=[]
    try:
        for rule in rules:attempted.append(rule);get('/stats/flowentry/add',rule)
        deadline=time.monotonic()+10
        while True:
            after={name:get('/stats/flow/'+str(int(sw['dpid'],16)))[str(int(sw['dpid'],16))] for name,sw in n['switches'].items()}
            if sum(r.get('cookie')==COOKIE for values in after.values() for r in values)==12:break
            if time.monotonic()>deadline:raise RuntimeError('Twelve web rules did not appear')
            time.sleep(.3)
        mutable={0x444A475700000000,0x444A444E00000000};mask=0xffffffff00000000
        def canonical(rs):return sorted(json.dumps({k:v for k,v in r.items() if k not in TRANSIENT},sort_keys=True) for r in rs if r.get('cookie')!=COOKIE and r.get('cookie',0)&mask not in mutable)
        checks={}
        for name,values in after.items():
            assert canonical(values)==canonical(before[name]),name+' teammate/default rules changed'
            ours=[r for r in values if r.get('cookie')==COOKIE]
            assert len(ours)==(4 if name in ['ovs1','ovs2','arista2'] else 0)
            for r in ours:
                assert r['table_id']==0 and r['priority']==PRIORITY and r['match'].get('nw_proto',r['match'].get('ip_proto'))==6
                assert len(r['actions'])==1 and r['actions'][0].startswith('OUTPUT:') and int(r['actions'][0].split(':')[1])<0xffffff00
            checks[name]={'owned_web_rules':len(ours),'teammate_default_rules_preserved':True}
        dns=get('/dj/dns/status');assert not dns['flow_errors']
        manifest['applied']=True;save(folder/'manifest.json',manifest);save(folder/'after.json',after)
        result={'installed_rules':12,'checks':checks,'dns_filter_still_loaded':True,'management_changes':False,'actual_web_delivery_verified':False,'manifest':str(folder/'manifest.json')}
        save(folder/'verification.json',result);print(json.dumps(result),flush=True)
    except BaseException:
        save(folder/'rollback.json',remove(attempted));raise


if __name__=='__main__':main()
