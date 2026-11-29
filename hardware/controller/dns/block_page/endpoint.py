"""Create/remove only the dedicated OVS1 block-page data endpoint."""
import argparse
import json
from pathlib import Path
import subprocess
import time

BRIDGE='br-sdn';IFACE='dj-block';PORT=100;ADDRESS='192.168.100.2/24';MAC='de:44:4a:44:4e:02'
MARKER=Path('/home/sdn/dj/sdn-block-page/private/endpoint-owned.json')


def run(*args):return subprocess.check_output(args,text=True).strip()


def up():
    MARKER.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    default=run('ip','-j','route','show','default')
    dpid=run('ovs-vsctl','get','Bridge',BRIDGE,'datapath_id')
    assert dpid.strip('"')=='000000000000001f','Unexpected OVS1 DPID'
    interfaces=json.loads(run('ovs-vsctl','--format=json','--columns=name,ofport,type','list','Interface'))['data']
    existing=next((r for r in interfaces if r[0]==IFACE),None)
    if existing:
        assert MARKER.exists() and existing[1:]==[PORT,'internal'],'Existing endpoint is not owned by this deployment'
    else:
        assert not any(r[1]==PORT for r in interfaces),'OpenFlow port is in use'
        routes=json.loads(run('ip','-j','route','show'))
        assert not any(r.get('dst')=='192.168.100.0/24' for r in routes),'An existing data-subnet route needs review'
        assert run('ovs-vsctl','get','Bridge',BRIDGE,'fail_mode')=='secure'
        MARKER.write_text(json.dumps({'interface':IFACE,'port':PORT,'address':ADDRESS,'mac':MAC,'default_route_before':default}));MARKER.chmod(0o600)
        run('ovs-vsctl','add-port',BRIDGE,IFACE,'--','set','Interface',IFACE,'type=internal','ofport_request='+str(PORT))
    deadline=time.monotonic()+5
    while int(run('ovs-vsctl','get','Interface',IFACE,'ofport'))!=PORT:
        if time.monotonic()>deadline:raise RuntimeError('Endpoint OpenFlow mapping was not assigned')
        time.sleep(.1)
    run('ip','link','set',IFACE,'address',MAC)
    addrs=json.loads(run('ip','-j','address','show','dev',IFACE))[0]['addr_info']
    if not any(a.get('local')=='192.168.100.2' for a in addrs):run('ip','address','add',ADDRESS,'dev',IFACE)
    run('ip','link','set',IFACE,'up')
    assert run('ip','-j','route','show','default')==default,'Default route changed unexpectedly'
    assert run('ovs-vsctl','get','Bridge',BRIDGE,'datapath_id')==dpid,'OpenFlow DPID changed unexpectedly'
    print(json.dumps({'interface':IFACE,'port':PORT,'address':ADDRESS,'management_default_route_unchanged':True}))


def down():
    if not MARKER.exists():return
    assert json.loads(MARKER.read_text())['interface']==IFACE
    interfaces=json.loads(run('ovs-vsctl','--format=json','--columns=name,ofport,type','list','Interface'))['data']
    existing=next((r for r in interfaces if r[0]==IFACE),None)
    if existing:
        assert existing[1] in [PORT,-1] and existing[2]=='internal'
        run('ovs-vsctl','del-port',BRIDGE,IFACE)
    MARKER.unlink()


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--down',action='store_true');args=parser.parse_args()
    down() if args.down else up()
