#!/usr/bin/env python3
"""Read-only, timestamp-aligned raw-source -> Prometheus -> Grafana audit.

Run from the deployed monitoring directory on the controller. It never polls
SNMP, changes a device, or alters the running collector.
"""
import collections
import datetime
import gzip
import json
import math
from pathlib import Path
import re
import sys
import time
import urllib.parse
import urllib.request
import zlib

ROOT=Path('/opt/sdn/monitoring')
PROM='http://10.9.8.99:9090'
SCOPE='project="sdn-hardware",job="sdn_hardware"'


def http(url,body=None,headers=None):
    headers=dict(headers or {},**{'Accept-Encoding':'gzip','User-Agent':'sdn-source-value-audit/1.0'})
    request=urllib.request.Request(url,data=json.dumps(body).encode() if body is not None else None,headers=headers)
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request,timeout=45) as r:
        data=r.read()
        if r.headers.get('Content-Encoding')=='gzip':data=gzip.decompress(data)
        return json.loads(data)


def prom(expr,when):
    return http(PROM+'/api/v1/query?'+urllib.parse.urlencode({'query':expr,'time':when}))['data']['result']


def key(name,labels):
    normalized={}
    for label,value in labels.items():
        if label in ['job','instance','__name__'] or value=='':continue
        value=str(value)
        # Prometheus 3 canonicalizes histogram/summary numeric boundary labels.
        if label in ['le','quantile']:
            try:value=str(float(value))
            except ValueError:pass
        normalized[label]=value
    return name,tuple(sorted(normalized.items()))


def samples(text):
    out={}
    for line in text.splitlines():
        if not line or line.startswith('#'):continue
        m=re.fullmatch(r'([a-zA-Z_:][\w:]*)(\{.*\})?\s+(\S+)(?:\s+\S+)?',line)
        if not m:continue
        name,labelstring,number=m.groups()
        labels={k:json.loads(v) for k,v in re.findall(r'(\w+)=("(?:[^"\\]|\\.)*")',labelstring or '')}
        out[key(name,labels)]=float(number)
    return out


def original_snapshot(stamp):
    latest=json.loads((ROOT/'raw/latest.json').read_text())
    if abs(latest['finished_at']-stamp)<0.00001:return latest
    for file in sorted((ROOT/'raw').glob('*.jsonl.gz'),reverse=True):
        with file.open('rb') as f:
            f.seek(max(0,file.stat().st_size-12*1024*1024));tail=f.read()
        end=len(tail)
        while True:
            start=tail.rfind(b'\x1f\x8b\x08',0,end)
            if start<0:break
            end=start
            try:
                raw=zlib.decompressobj(31).decompress(tail[start:]);row=json.loads(raw)
            except (ValueError,zlib.error):continue
            if abs(row['finished_at']-stamp)<0.00001:return row
            if row['finished_at']<stamp-120:break
    raise RuntimeError('Matching original snapshot was not found; no later snapshot substituted')


def equal(a,b):
    return a==b or math.isnan(a) and math.isnan(b)


def main():
    when=int(time.time())
    live=prom('{__name__=~"sdn_.*",'+SCOPE+'}',when)
    actual={key(r['metric']['__name__'],r['metric']):float(r['value'][1]) for r in live}
    stamp=next(v for (name,labels),v in actual.items() if name=='sdn_collection_timestamp_seconds')
    snapshot=original_snapshot(stamp)
    report={'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'evaluation_time':when,
            'source_collection_finished_at':stamp,'source_sequence':snapshot['sequence'],
            'stored_samples':len(actual),'source_checked':collections.Counter(),'source_mismatches':[],
            'integer_rounding_count':0,'integer_rounding_examples':[]}

    def compare(name,labels,original,family):
        k=key(name,dict(labels,project='sdn-hardware'));observed=actual.get(k)
        report['source_checked'][family]+=1
        if observed is None or not equal(float(original),observed):
            if len(report['source_mismatches'])<30:report['source_mismatches'].append({'metric':name,'labels':labels,'raw':str(original),'stored':str(observed)})
        elif isinstance(original,int) and int(observed)!=original:
            report['integer_rounding_count']+=1
            if len(report['integer_rounding_examples'])<10:report['integer_rounding_examples'].append({'metric':name,'device':labels.get('device'),'raw_integer':str(original),'stored_float_integer':str(int(observed)),'difference':str(int(observed)-original)})

    # Independently parse the original host exposition and ASN.1 numeric output.
    for source,r in snapshot['records'].items():
        if source.endswith(':node') and r['ok']:
            device=source.split(':')[0]
            for (name,labels),value in samples(r['body']).items():
                labels={('source_device' if k=='device' else 'source_project' if k=='project' else k):v for k,v in labels}
                labels['device']=device
                compare('sdn_'+name,labels,value,'linux_original_numeric_samples')
    for r in snapshot['latest_snmp'].values():
        for group in r['groups'].values():
            for line in group.get('body','').splitlines():
                if ' = ' not in line:continue
                oid,payload=line.split(' = ',1)
                datatype='untyped'
                typed=re.match(r'^(\w+):\s*(.*)',payload)
                if typed:datatype,payload=typed.groups()
                token=payload.split()[0] if payload.split() else ''
                try:value=int(token)
                except ValueError:continue
                compare('sdn_snmp_numeric',{'device':r['device'],'oid':oid,'type':datatype},value,'snmp_original_numeric_values')
    # Independently compare original OpenFlow counters and table statistics.
    for source,r in snapshot['records'].items():
        device,_,kind=source.partition(':')
        if kind not in ['port','flow','table','aggregateflow'] or not r['ok']:continue
        rows=next(iter(json.loads(r['body']).values()),[])
        if kind=='port':
            for row in rows:
                for field,value in row.items():
                    if field=='port_no' or not isinstance(value,(int,float)):continue
                    suffix='_total' if field.startswith(('rx_','tx_')) or field=='collisions' else ''
                    compare('sdn_port_'+field+suffix,{'device':device,'port':row['port_no']},value,'openflow_port_counters')
        elif kind in ['table','aggregateflow']:
            for row in rows:
                for field,value in row.items():
                    if field!='table_id' and isinstance(value,(int,float)):
                        compare('sdn_'+kind+'_'+field,{'device':device,'table':row.get('table_id','all')},value,'openflow_table_statistics')
        else:
            compare('sdn_flow_rule_count',{'device':device},len(rows),'openflow_flow_counts')
            for row in rows:
                for name,field in [('sdn_flow_packet_count_total','packet_count'),('sdn_flow_byte_count_total','byte_count'),('sdn_flow_duration_sec','duration_sec')]:
                    candidates=[dict(labels) for (metric,labels) in actual if metric==name and dict(labels).get('device')==device and dict(labels).get('table')==str(row['table_id']) and dict(labels).get('cookie')==str(row['cookie'])]
                    if len(candidates)==1:compare(name,candidates[0],row[field],'openflow_original_flow_counters')
    # Reconcile every exported value, including derived/health labels, against
    # the replayed source snapshot. This checks storage transport, not calibration.
    sys.path.insert(0,str(ROOT))
    from sdn_monitor.server import Collector
    replay=samples(Collector(ROOT,ROOT/'nsot.json').build_metrics(snapshot))
    mismatches=[{'metric':k[0],'labels':dict(k[1]),'expected':str(v),'stored':str(actual.get(k))} for k,v in replay.items() if k not in actual or not equal(v,actual[k])]
    report['full_export_replay']={'expected_samples':len(replay),'stored_samples':len(actual),'mismatches':mismatches[:30],'unexpected_stored_samples':len(set(actual)-set(replay))}
    print('Raw source and Prometheus reconciliation complete',flush=True)

    # Check every ordinary dashboard query against Grafana's real datasource
    # response at the same evaluation time. The large collapsed raw SNMP table
    # is already checked value-by-value above rather than downloading 41k frames.
    expressions=json.loads(Path('/opt/sdn/ui/sdn_ui/monitoring_queries.json').read_text())
    expressions=[e for e in expressions if e!='sdn_snmp_numeric{project="sdn-hardware"}']
    token=Path('/var/lib/sdn/ui/grafana-viewer-token').read_text().strip()
    queries=[{'refId':str(i),'datasource':{'uid':'sdn-prometheus','type':'prometheus'},'expr':expr,'instant':True,'range':False,'format':'time_series','intervalMs':30000,'maxDataPoints':100} for i,expr in enumerate(expressions)]
    result=http('http://10.9.8.238:3000/api/ds/query',{'queries':queries,'from':str((when-120)*1000),'to':str(when*1000)},{'Authorization':'Bearer '+token,'Content-Type':'application/json'})
    grafana=[]
    for i,expr in enumerate(expressions):
        expected={tuple(sorted((k,v) for k,v in r['metric'].items() if k!='__name__')):float(r['value'][1]) for r in prom(expr,when)}
        frames=result['results'][str(i)]
        observed={}
        for frame in frames.get('frames',[]):
            for index,field in enumerate(frame['schema']['fields']):
                if field['type']=='number':
                    labels=tuple(sorted((k,v) for k,v in field.get('labels',{}).items() if k!='__name__'))
                    values=frame['data']['values'][index]
                    if values:observed[labels]=float(values[-1])
        ok=set(expected)==set(observed) and all(equal(value,observed[k]) for k,value in expected.items())
        grafana.append({'expression':expr,'series':len(expected),'matched':ok,'error':frames.get('error')})
    report['grafana_queries']=grafana
    report['source_checked']=dict(report['source_checked'])
    report['source_and_storage_match']=not report['source_mismatches'] and not mismatches and set(actual)==set(replay)
    report['grafana_matches_prometheus']=all(v['matched'] for v in grafana)
    report['all_checks_passed']=report['source_and_storage_match'] and report['grafana_matches_prometheus']
    path=ROOT/'raw/value-audit-latest.json';path.write_text(json.dumps(report,indent=2)+'\n');path.chmod(0o600)
    print(json.dumps({'all_checks_passed':report['all_checks_passed'],'stored_samples':len(actual),'source_checked':report['source_checked'],'raw_mismatches':report['source_mismatches'][:3],'full_export_mismatches':mismatches[:3],'integer_rounding_count':report['integer_rounding_count'],'integer_rounding_examples':report['integer_rounding_examples'][:2],'grafana_queries_checked':len(grafana),'grafana_failed_queries':[v for v in grafana if not v['matched']]}),flush=True)
    if not report['all_checks_passed']:raise SystemExit(1)


if __name__=='__main__':main()
