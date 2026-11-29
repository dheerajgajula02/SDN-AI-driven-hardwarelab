"""Bounded, read-only replay of the overlapping requests that stalled Trace."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import time
import urllib.parse
import urllib.request
import sys

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from hardware_trace.flowcheck import crosscheck


def main():
    root=Path(sys.argv[1]);root.mkdir(mode=0o700,parents=True,exist_ok=True)
    query=urllib.parse.urlencode({'src':'ovs1','dst':'1.1.1.1','packet':json.dumps({'in_port':2})})
    routes={'topology':'/lab9/trace/topology','trace':'/lab9/trace?'+query,'status':'/lab9/trace/status'}
    samples=[]
    def get(name,path):
        start=time.monotonic()
        with urllib.request.urlopen('http://10.200.0.70:8080'+path,timeout=10) as r:body=json.load(r)
        record={'endpoint':name,'seconds':round(time.monotonic()-start,4),'ok':True}
        if name=='trace':
            record['flow_status']=body['flow_validation']['status'];assert record['flow_status']=='matches'
        if name=='topology':
            record['connected']=sum(s['connected'] for s in body['snapshot']['switches'].values());assert record['connected']==5
        return record
    for index in range(5):
        with ThreadPoolExecutor(max_workers=3) as pool:
            tasks=[pool.submit(get,n,p) for n,p in routes.items()]
            rows=[task.result() for task in tasks]
        samples.append({'round':index+1,'requests':rows})
        print(json.dumps(samples[-1]),flush=True)
        time.sleep(1)
    result={'request_count':15,'rounds':samples,'passed':True,'max_seconds':max(r['seconds'] for s in samples for r in s['requests']),
            'bound_seconds_per_request':10,'device_changes':False}
    p=root/'stability.json';p.write_text(json.dumps(result,indent=2));p.chmod(0o600)
    print(json.dumps(result));return 0

if __name__=='__main__':raise SystemExit(main())
