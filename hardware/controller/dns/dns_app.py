"""DNS verdict integration and HTTP-only block-page data path under DJ."""
import copy
import json
import os
from pathlib import Path
import struct
import sys
import time
import urllib.parse
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,'/opt/sdn/controller/gateway')
from eventlet import queue,tpool
from ryu.app.wsgi import ControllerBase,WSGIApplication,route
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER,MAIN_DISPATCHER,set_ev_cls
from ryu.lib import hub
from ryu.ofproto import ofproto_v1_3
from webob import Response
from sdn_gateway.core import Topology,mac_bytes,parse_frame,table_for,HP_TABLE,HP_SOFTWARE_TABLE
from sdn_dns.core import COOKIE_BASE,COOKIE_MASK,PAGE_IP,PAGE_MAC,PAGE_PORT,PAGE_INTERFACE,Decisions,source_url,udp_dns,blocked_dns,udp_reply


class DnsApp(app_manager.RyuApp):
    OFP_VERSIONS=[ofproto_v1_3.OFP_VERSION]
    _CONTEXTS={'wsgi':WSGIApplication}

    def __init__(self,*args,**kwargs):
        super(DnsApp,self).__init__(*args,**kwargs)
        self.project=Path(__file__).resolve().parent
        nsot=json.loads(Path(os.environ.get('SDN_NSOT','/etc/sdn/nsot.json')).read_text())
        nsot=copy.deepcopy(nsot);sw=nsot['switches']['ovs1']
        if PAGE_INTERFACE in sw['data_interfaces'] or PAGE_PORT in sw['openflow_ports'].values():
            raise ValueError('Block-page port conflicts with shared inventory')
        sw['data_interfaces'].append(PAGE_INTERFACE);sw['openflow_ports'][PAGE_INTERFACE]=PAGE_PORT
        self.topology=Topology(nsot)
        # Same forwarding switches as the gateway app: the primary path plus Arista1/HP1 for the standby link.
        names=os.environ.get('SDN_GATEWAY_SWITCHES','ovs1,ovs2,arista2,arista1,hp1').split(',')
        self.topology.forwarders={self.topology.dpids[n.strip()] for n in names}
        self.page=(self.topology.dpids['ovs1'],PAGE_PORT)
        self.test_hosts={ip for ip in os.environ.get('SDN_DNS_TEST_HOSTS','').split(',') if ip}
        self.decisions=Decisions(source_url(Path(os.environ.get('SDN_DNS_SOURCE','/etc/sdn/dns.source'))))
        self.datapaths={};self.transactions={};self.errors=[];self.page_plans={}
        self.work=queue.Queue(maxsize=32)
        private=Path(os.environ.get('SDN_DNS_STATE','/var/lib/sdn/dns'))
        private.mkdir(mode=0o700,exist_ok=True);private.chmod(0o700)
        self.event_file=private/'events.jsonl'
        self.restore_errors=0
        if self.event_file.exists():
            with self.event_file.open() as saved:
                for line in saved:
                    try:self.decisions.retain(json.loads(line))
                    except (ValueError,KeyError,TypeError):self.restore_errors+=1
        self.workers=[hub.spawn(self._worker) for _ in range(2)]
        kwargs['wsgi'].register(DnsAPI,{'app':self})

    def gateway(self):
        app=app_manager.lookup_service_brick('GatewayApp')
        return app.engine if app else None

    def close(self):
        for worker in self.workers:hub.kill(worker)
        self.workers=[]
        super(DnsApp,self).close()

    def _table(self,dp):return table_for(self.topology.drivers[dp.id])

    def _delete(self,dp,cookie,mask=0xffffffffffffffff):
        # HP: its two writable tables (table 0 is fixed); every other switch: all tables.
        p,o=dp.ofproto_parser,dp.ofproto
        tables=(HP_TABLE,HP_SOFTWARE_TABLE) if self.topology.drivers[dp.id]=='procurve' else (o.OFPTT_ALL,)
        for table in tables:
            dp.send_msg(p.OFPFlowMod(datapath=dp,command=o.OFPFC_DELETE,cookie=cookie,cookie_mask=mask,
                table_id=table,out_port=o.OFPP_ANY,out_group=o.OFPG_ANY,match=p.OFPMatch()))

    def _send(self,dp,ingress,output,data,local_reply=False):
        if output not in self.topology.allowed.get(dp.id,set()) or not self.topology.up(dp.id,output):return
        p,o=dp.ofproto_parser,dp.ofproto
        dp.send_msg(p.OFPPacketOut(datapath=dp,buffer_id=o.OFP_NO_BUFFER,
            in_port=o.OFPP_CONTROLLER if local_reply else ingress,
            actions=[p.OFPActionOutput(output)],data=data))

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures,CONFIG_DISPATCHER)
    def switch_features(self,ev):
        dp=ev.msg.datapath
        if dp.id not in self.topology.forwarders:return
        self.datapaths[dp.id]=dp;self.topology.connected.add(dp.id)
        p,o=dp.ofproto_parser,dp.ofproto
        self._delete(dp,COOKIE_BASE,COOKIE_MASK)
        # TCP 53 is punted too and never forwarded: with the gateway's default route to the Internet, DNS over TCP
        # would otherwise reach outside resolvers without the verdict check. (This app answers UDP DNS only.)
        matches=[{'eth_type':2048,'ip_proto':17,'udp_dst':53},
                 {'eth_type':2048,'ip_proto':17,'udp_src':53},
                 {'eth_type':2048,'ip_proto':6,'ipv4_dst':PAGE_IP,'tcp_dst':80},
                 {'eth_type':2048,'ip_proto':6,'ipv4_src':PAGE_IP,'tcp_src':80},
                 {'eth_type':2048,'ip_proto':6,'tcp_dst':53}]
        # GatewayApp already punts ARP on these same three switches. Both apps
        # parse Packet-In by protocol; do not replace its rule or require new
        # vendor-specific ARP match fields just for the page endpoint.
        for index,match in enumerate(matches,1):
            actions=[p.OFPActionOutput(o.OFPP_CONTROLLER,o.OFPCML_NO_BUFFER)]
            dp.send_msg(p.OFPFlowMod(datapath=dp,table_id=self._table(dp),cookie=COOKIE_BASE|index,priority=140,
                match=p.OFPMatch(**match),instructions=[p.OFPInstructionActions(o.OFPIT_APPLY_ACTIONS,actions)]))
        dp.send_msg(p.OFPPortDescStatsRequest(dp,0))

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply,MAIN_DISPATCHER)
    def port_desc(self,ev):
        for port in ev.msg.body:self._port(ev.msg.datapath,port)

    @set_ev_cls(ofp_event.EventOFPPortStatus,MAIN_DISPATCHER)
    def port_status(self,ev):self._port(ev.msg.datapath,ev.msg.desc)

    def _port(self,dp,port):
        if dp.id not in self.topology.forwarders:return
        changed=self.topology.port(dp.id,port.port_no,port.config,port.state)
        if changed:
            self.transactions.clear()
            for item in self.datapaths.values():
                for plan in self.page_plans.values():self._delete(item,plan['cookie'])
            self.page_plans.clear()

    def _key(self,info):
        q=info['dns']
        if q['response']:return (info['dst'],info['src'],info['dport'],q['id'],q['domain'],q['type'])
        return (info['src'],info['dst'],info['sport'],q['id'],q['domain'],q['type'])

    def _host(self,info,dp,port):
        gateway=self.gateway()
        if gateway is None:raise ValueError('Gateway application unavailable')
        ip=info['dst'] if info['dns']['response'] else info['src']
        if self.topology.role(dp.id,port)=='host' and (dp.id,port)!=self.page and not info['dns']['response']:
            return gateway._binding(ip,info['eth_src'],dp.id,port)
        host=gateway.hosts.get(ip)
        if not host:raise ValueError('Unknown host attachment')
        return host

    def _forward(self,dp,port,frame,info):
        host=self._host(info,dp,port);path=self.topology.route(host['dpid'],host['port'])
        reverse=info['dns']['response']
        if reverse:path=[(d,o,i) for d,i,o in reversed(path)]
        output=next((o for d,i,o in path if d==dp.id and i==port),None)
        if output is None or output==port:raise ValueError('DNS packet is outside its physical path')
        mac=host['mac'] if reverse else self.topology.router_mac
        if reverse and info['eth_src']!=self.topology.router_mac:raise ValueError('Unexpected router MAC')
        self._send(dp,port,output,mac_bytes(mac)+frame[6:])

    def _record(self,domain,decision,host,**extra):
        extra['input_origin']='isolated-netns-test' if host in self.test_hosts else 'observed-client'
        row=self.decisions.record(domain,decision,host,**extra)
        fd=os.open(self.event_file,os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)
        with os.fdopen(fd,'w') as f:f.write(json.dumps(row)+'\n')

    def _apply(self,dp,port,frame,info,decision,cache_hit=False):
        host=self._host(info,dp,port)
        if self.topology.role(dp.id,port)!='host' or (dp.id,port)==self.page:return
        self._record(info['dns']['domain'],decision,host['ip'],cache_hit=cache_hit,
                     resolver=info['dst'],transaction_id=info['dns']['id'])
        if decision['verdict']=='bad':
            request=mac_bytes(self.topology.router_mac)+frame[6:]
            self._send(dp,port,port,udp_reply(request,blocked_dns(info['dns'])),local_reply=True)
        else:
            self.transactions[self._key(info)]=time.monotonic()
            self._forward(dp,port,frame,info)

    def _worker(self):
        while self.is_active:
            item=self.work.get()
            try:
                dp,port,frame,info=item;domain=info['dns']['domain']
                cached=self.decisions.cache.get(domain)
                if cached and time.monotonic()-cached[0]<30:
                    self._apply(dp,port,frame,info,cached[1],True);continue
                result=tpool.execute(self.decisions.fetch,domain)
                if result['available']:
                    self.decisions.cache[domain]=(time.monotonic(),result)
                    if len(self.decisions.cache)>512:self.decisions.cache.pop(next(iter(self.decisions.cache)))
                self._apply(dp,port,frame,info,result)
            except Exception as error:
                self.logger.warning('DNS worker did not forward: %s',type(error).__name__)
            finally:self.work.task_done()

    def _page_rules(self,host,path):
        cookie=COOKIE_BASE|max(16,zlib.crc32(('page'+host['ip']+host['mac']).encode()))
        previous=self.page_plans.get(host['ip'])
        if previous and previous['path']==path and time.monotonic()-previous['at']<30:return
        if previous and previous['path']!=path:
            for dp in self.datapaths.values():self._delete(dp,previous['cookie'])
        for d,i,o in path:
            dp=self.datapaths.get(d)
            if dp is None:return
            p,proto=dp.ofproto_parser,dp.ofproto
            for ingress,output,src,dst,l4 in [(i,o,host['ip'],PAGE_IP,{'tcp_dst':80}),
                                             (o,i,PAGE_IP,host['ip'],{'tcp_src':80})]:
                match={'in_port':ingress,'eth_type':2048,'ip_proto':6,'ipv4_src':src,'ipv4_dst':dst,**l4}
                dp.send_msg(p.OFPFlowMod(datapath=dp,table_id=self._table(dp),cookie=cookie,priority=180,idle_timeout=60,
                    match=p.OFPMatch(**match),instructions=[p.OFPInstructionActions(proto.OFPIT_APPLY_ACTIONS,[p.OFPActionOutput(output)])]))
        self.page_plans[host['ip']]={'cookie':cookie,'path':path,'at':time.monotonic()}

    def _page_packet(self,dp,port,frame):
        info=parse_frame(frame)
        is_arp=info is not None and info['protocol']=='arp'
        if not is_arp:
            if len(frame)<54 or frame[12:14]!=b'\x08\x00' or frame[23]!=6:return False
            ip=frame[14:];ihl=(ip[0]&15)*4
            if ihl<20 or len(ip)<ihl+20 or struct.unpack('!H',ip[6:8])[0]&0x3fff:return False
            import ipaddress
            src,dst=str(ipaddress.ip_address(ip[12:16])),str(ipaddress.ip_address(ip[16:20]))
            sport,dport=struct.unpack('!HH',ip[ihl:ihl+4])
            if not(dst==PAGE_IP and dport==80 or src==PAGE_IP and sport==80):return False
            info={'src':src,'dst':dst,'eth_src':':'.join('%02x'%x for x in frame[6:12])}
        if PAGE_IP not in (info['src'],info['dst']):return False
        gateway=self.gateway()
        if gateway is None:return True
        reverse=info['src']==PAGE_IP
        if reverse:
            if info['eth_src']!=PAGE_MAC:return True
            host=gateway.hosts.get(info['dst'])
            if not host:return True
        else:
            if (dp.id,port)==self.page:return True
            host=gateway._binding(info['src'],info['eth_src'],dp.id,port)
        path=self.topology.route(host['dpid'],host['port'],self.page)
        ordered=[(d,o,i) for d,i,o in reversed(path)] if reverse else path
        output=next((o for d,i,o in ordered if d==dp.id and i==port),None)
        if output is None or output==port:return True
        if not is_arp:self._page_rules(host,path)
        self._send(dp,port,output,mac_bytes(host['mac'] if reverse else PAGE_MAC)+frame[6:])
        return True

    @set_ev_cls(ofp_event.EventOFPPacketIn,MAIN_DISPATCHER)
    def packet_in(self,ev):
        msg=ev.msg;dp=msg.datapath;port=msg.match.get('in_port');frame=bytes(msg.data)
        if dp.id not in self.datapaths:return
        try:
            if self._page_packet(dp,port,frame):return
            info=udp_dns(frame)
            if info is None:return
            now=time.monotonic();self.transactions={k:v for k,v in self.transactions.items() if now-v<30}
            host=self._host(info,dp,port)
            key=self._key(info)
            if not info['dns']['response'] and self.topology.role(dp.id,port)=='host':
                try:self.work.put_nowait((dp,port,frame,info))
                except queue.Full:self._apply(dp,port,frame,info,{'verdict':'unavailable','available':False,'reason':'Verdict queue full','raw':None})
            elif key in self.transactions:self._forward(dp,port,frame,info)
        except ValueError as error:
            self.decisions.counts['malformed']+=1
            self.logger.debug('DNS/path validation: %s',error)

    @set_ev_cls(ofp_event.EventOFPErrorMsg,MAIN_DISPATCHER)
    def error(self,ev):
        msg=ev.msg;data=bytes(msg.data)
        if len(data)>=16 and data[1]==14:
            cookie=int.from_bytes(data[8:16],'big')
            if cookie&COOKIE_MASK==COOKIE_BASE:
                self.errors.append({'at':time.time(),'dpid':msg.datapath.id,'cookie':cookie,'type':msg.type,'code':msg.code});self.errors=self.errors[-64:]


class DnsAPI(ControllerBase):
    def __init__(self,req,link,data,**kwargs):
        super(DnsAPI,self).__init__(req,link,data,**kwargs);self.app=data['app']

    @route('dj_dns_status','/dj/dns/status',methods=['GET'])
    def status(self,req,**kwargs):
        value=self.app.decisions.status();value.update(flow_errors=self.app.errors,queue_depth=self.app.work.qsize(),restore_errors=self.app.restore_errors,
            forwarding_switches=sorted(self.app.topology.names[d] for d in self.app.topology.forwarders),
            block_page_up=self.app.topology.up(*self.app.page))
        return Response(content_type='application/json',body=json.dumps(value,indent=2).encode())

    @route('dj_dns_reason','/dj/dns/reason',methods=['GET'])
    def reason(self,req,**kwargs):
        domain=req.params.get('domain','').lower().rstrip('.')
        row=self.app.decisions.blocked_latest.get(domain)
        value={'domain':domain,'blocked':row is not None,'reason':row['reason'] if row else None,
               'observed_at':row['at'] if row else None}
        return Response(content_type='application/json',body=json.dumps(value).encode())
