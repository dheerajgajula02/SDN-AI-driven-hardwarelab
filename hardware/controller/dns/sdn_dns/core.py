"""DNS wire parsing, verdict lookup and HTTP-demo replies, without Ryu I/O."""
import ipaddress
import json
import re
import struct
import time
import urllib.parse
import urllib.request

COOKIE_BASE = 0x444A444E00000000
COOKIE_MASK = 0xffffffff00000000
PAGE_IP = '192.168.100.2'
PAGE_MAC = 'de:44:4a:44:4e:02'
PAGE_PORT = 100
PAGE_INTERFACE = 'dj-block'


def checksum(data):
    if len(data) % 2:data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data)//2), data))
    while total >> 16:total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def dns_message(data):
    if len(data) < 17:raise ValueError('Short DNS message')
    txid, flags, qd, an, ns, ar = struct.unpack('!6H', data[:12])
    if qd != 1 or flags & 0x7800:raise ValueError('Requires one standard DNS question')
    def name(offset, seen):
        labels = [];end = None
        while True:
            if offset >= len(data) or offset in seen or len(seen) > 128:raise ValueError('Invalid DNS name')
            seen.add(offset);size = data[offset];offset += 1
            if size == 0:return labels, end or offset
            if size & 0xc0 == 0xc0:
                if offset >= len(data):raise ValueError('Short DNS pointer')
                pointer = ((size & 63) << 8) | data[offset]
                more, ignored = name(pointer, seen)
                return labels+more, end or offset+1
            if size > 63 or offset+size > len(data):raise ValueError('Invalid DNS label')
            label = data[offset:offset+size]
            if not re.fullmatch(rb'[A-Za-z0-9_-]+',label):raise ValueError('Unsupported DNS label')
            labels.append(label);offset += size
    labels, end = name(12,set())
    if not labels or end+4 > len(data):raise ValueError('Missing DNS question')
    domain = b'.'.join(labels).decode('ascii').lower()
    if len(domain) > 253:raise ValueError('Domain too long')
    qtype, qclass = struct.unpack('!HH', data[end:end+4])
    if qclass != 1:raise ValueError('Only IN questions are supported')
    question = b''.join(bytes([len(label)])+label for label in labels)+b'\0'+struct.pack('!HH',qtype,qclass)
    return {'id':txid,'flags':flags,'domain':domain,'type':qtype,'class':qclass,'question':question,'response':bool(flags&0x8000)}


def udp_dns(frame):
    if len(frame) < 42 or frame[12:14] != b'\x08\x00':return None
    ip = frame[14:];ihl = (ip[0]&15)*4
    if ip[0]>>4 != 4 or ihl < 20 or len(ip) < ihl+8 or ip[9] != 17:return None
    if struct.unpack('!H',ip[6:8])[0] & 0x3fff:return None
    size = struct.unpack('!H',ip[2:4])[0]
    sport,dport,length,ignored = struct.unpack('!HHHH',ip[ihl:ihl+8])
    if 53 not in (sport,dport):return None
    if length < 8 or ihl+length > size or size > len(ip):raise ValueError('Truncated UDP DNS')
    payload = ip[ihl+8:ihl+length]
    return {'src':str(ipaddress.ip_address(ip[12:16])),'dst':str(ipaddress.ip_address(ip[16:20])),
            'sport':sport,'dport':dport,'dns':dns_message(payload),'payload':payload,
            'eth_src':':'.join('%02x'%v for v in frame[6:12]),'eth_dst':':'.join('%02x'%v for v in frame[:6])}


def blocked_dns(query):
    # A points at the actual HTTP demo endpoint. Other types get NODATA so an
    # AAAA/HTTPS lookup cannot reveal the blocked site's real endpoint.
    answer = query['type'] in (1,255)
    flags = 0x8080 | (query['flags'] & 0x0100)
    data = struct.pack('!6H',query['id'],flags,1,int(answer),0,0)+query['question']
    if answer:data += struct.pack('!HHHIH',0xc00c,1,1,10,4)+ipaddress.ip_address(PAGE_IP).packed
    return data


def udp_reply(frame, payload):
    request = udp_dns(frame)
    source,dest = ipaddress.ip_address(request['dst']).packed,ipaddress.ip_address(request['src']).packed
    length = len(payload)+8
    udp = struct.pack('!4H',request['dport'],request['sport'],length,0)+payload
    check = checksum(source+dest+b'\0\x11'+struct.pack('!H',length)+udp) or 65535
    udp = udp[:6]+struct.pack('!H',check)+udp[8:]
    ip = struct.pack('!BBHHHBBH4s4s',0x45,0,20+length,0,0,64,17,0,source,dest)
    ip = ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return frame[6:12]+frame[:6]+b'\x08\x00'+ip+udp


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Verdict redirects are not followed')


def source_url(path):
    urls = re.findall(r'https?://\S+',path.read_text())
    if not urls:raise ValueError('No verdict URL in .dns.source')
    url = urllib.parse.urlsplit(urls[0])
    if url.hostname != '52.86.141.106' or url.scheme != 'http' or url.port not in (None,80) or url.username:
        raise ValueError('Unexpected verdict service; review the source configuration')
    return urllib.parse.urlunsplit((url.scheme,url.netloc,url.path.rstrip('/'),'',''))


def lookup(base, domain, opener=None):
    req = urllib.request.Request(base+'?'+urllib.parse.urlencode({'url':domain}),
             headers={'Accept':'application/json','User-Agent':'sdn-lab-dns-integration/1.0'})
    client = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    try:
        with client.open(req,timeout=2.5) as response:
            raw = response.read(16385)
            if len(raw)>16384:raise ValueError('Oversized verdict response')
            value = json.loads(raw)
        if not isinstance(value,dict) or value.get('verdict') not in ('good','bad'):
            raise ValueError('Invalid verdict')
        if value.get('url','').lower().rstrip('.') != domain:raise ValueError('Verdict domain differs')
        if not isinstance(value.get('reason'),str):raise ValueError('Missing verdict reason')
        return {'verdict':value['verdict'],'reason':value['reason'],'raw':value,'available':True}
    except Exception as error:
        return {'verdict':'unavailable','reason':'Verdict API unavailable: '+type(error).__name__,
                'available':False,'error_type':type(error).__name__,'raw':None}


class Decisions:
    def __init__(self, base, fetch=None, clock=time.monotonic):
        self.base,self.clock = base,clock
        self.fetch = fetch or (lambda domain:lookup(base,domain))
        self.cache = {}
        self.history = []
        self.blocked_latest = {}
        self.counts = {'allowed':0,'blocked':0,'unavailable_allowed':0,'malformed':0}

    def retain(self, row):
        if not isinstance(row.get('domain'),str) or row.get('action') not in ('allowed','blocked'):
            raise ValueError('Invalid saved DNS decision')
        self.counts['unavailable_allowed' if not row['available'] else row['action']] += 1
        self.history.append(dict(row));self.history = self.history[-200:]
        if row['available']:
            if row['verdict']=='bad':
                self.blocked_latest.pop(row['domain'],None)
                self.blocked_latest[row['domain']] = dict(row)
                if len(self.blocked_latest)>512:self.blocked_latest.pop(next(iter(self.blocked_latest)))
            elif row['verdict']=='good':
                self.blocked_latest.pop(row['domain'],None)

    def record(self, domain, decision, host, **extra):
        action = 'blocked' if decision['verdict']=='bad' else 'allowed'
        row = {'at':time.time(),'domain':domain,'host':host,'action':action,**decision,**extra}
        self.retain(row)
        return row

    def status(self):
        return {'policy':{'bad':'HTTP demo DNS sinkhole','api_unavailable':'allow and log',
                          'dns_transport':'IPv4 UDP/53','https_block_page_supported':False},
                'verdict_url':self.base,'block_page':{'ip':PAGE_IP,'mac':PAGE_MAC,'switch':'ovs1',
                 'interface':PAGE_INTERFACE,'port':PAGE_PORT},'counts':self.counts,
                'recent':self.history,'blocked_latest':list(reversed(list(self.blocked_latest.values()))),
                'cache_seconds':30,'flooding_enabled':False}
