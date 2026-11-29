import io
import ipaddress
import json
from pathlib import Path
import socket
import struct
import tempfile
import unittest

from sdn_dns.core import dns_message,blocked_dns,udp_reply,udp_dns,lookup,source_url,checksum,Decisions,PAGE_IP
from block_page.server import render


def query(domain='malware.wicar.org',qtype=1,ident=1234):
    return struct.pack('!6H',ident,0x100,1,0,0,0)+b''.join(bytes([len(l)])+l.encode() for l in domain.split('.'))+b'\0'+struct.pack('!HH',qtype,1)


def request(domain='malware.wicar.org',qtype=1):
    payload=query(domain,qtype)
    udp=struct.pack('!4H',12345,53,len(payload)+8,0)+payload
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),1,0,64,17,0,socket.inet_aton('192.168.100.100'),socket.inet_aton('8.8.8.8'))
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return bytes.fromhex('002155e758005c260a248f5a0800')+ip+udp


class Response(io.BytesIO):
    def __enter__(self):return self
    def __exit__(self,*args):self.close()


class Opener:
    def __init__(self,value=None,error=None):self.value,self.error=value,error;self.url=None
    def open(self,req,timeout):
        self.url=req.full_url
        if self.error:raise self.error
        return Response(self.value)


class DnsCoreTests(unittest.TestCase):
    def test_a_sinkhole_preserves_transaction_and_question(self):
        q=dns_message(query());reply=blocked_dns(q)
        parsed=dns_message(reply)
        self.assertEqual(parsed['id'],1234);self.assertTrue(parsed['response'])
        self.assertEqual(reply[12:12+len(q['question'])],q['question'])
        self.assertEqual(reply[-4:],socket.inet_aton(PAGE_IP))
        self.assertEqual(struct.unpack('!H',reply[6:8])[0],1)
        self.assertFalse(struct.unpack('!H',reply[2:4])[0]&0x20)

    def test_aaaa_and_https_types_return_nodata(self):
        for qtype in [28,65,16]:
            reply=blocked_dns(dns_message(query(qtype=qtype)))
            self.assertEqual(struct.unpack('!H',reply[6:8])[0],0)
            self.assertEqual(len(reply),len(query(qtype=qtype)))

    def test_udp_reply_addresses_lengths_and_checksums(self):
        frame=request();payload=blocked_dns(dns_message(query()));reply=udp_reply(frame,payload)
        info=udp_dns(reply)
        self.assertEqual((info['src'],info['dst'],info['sport'],info['dport']),('8.8.8.8','192.168.100.100',53,12345))
        self.assertEqual(reply[:6],frame[6:12]);self.assertEqual(reply[6:12],frame[:6])
        self.assertEqual(checksum(reply[14:34]),0)
        ip=reply[14:34];udp=reply[34:];pseudo=ip[12:20]+b'\0\x11'+struct.pack('!H',len(udp))
        self.assertEqual(checksum(pseudo+udp),0)

    def test_good_bad_and_correct_api_parameter(self):
        for value in ['good','bad']:
            opener=Opener(json.dumps({'url':'google.com','verdict':value,'reason':'test'}).encode())
            d=lookup('http://52.86.141.106/check','google.com',opener)
            self.assertEqual(d['verdict'],value);self.assertTrue(d['available'])
            self.assertEqual(opener.url,'http://52.86.141.106/check?url=google.com')

    def test_unavailable_or_invalid_api_is_not_silently_good(self):
        samples=[Opener(error=TimeoutError()),Opener(b'not json'),Opener(b'{}'),
                 Opener(b'{"url":"other.com","verdict":"bad","reason":"test"}'),
                 Opener(b'{"url":"google.com","verdict":"maybe","reason":"test"}')]
        for opener in samples:
            d=lookup('http://52.86.141.106/check','google.com',opener)
            self.assertEqual(d['verdict'],'unavailable');self.assertFalse(d['available'])
            e=Decisions('test');record=e.record('google.com',d,'192.168.100.100')
            self.assertEqual(record['action'],'allowed');self.assertEqual(e.counts['unavailable_allowed'],1)

    def test_domain_normalization_and_dns_compression(self):
        self.assertEqual(dns_message(query('GOOGLE.COM'))['domain'],'google.com')
        data=struct.pack('!6H',12,0x100,1,0,0,0)+b'\xc0\x12'+struct.pack('!HH',1,1)+b'\x06google\x03com\0'
        self.assertEqual(dns_message(data)['domain'],'google.com')

    def test_compression_loop_and_multiple_questions_rejected(self):
        for data in [struct.pack('!6H',12,0x100,1,0,0,0)+b'\xc0\x0c'+b'\0'*10,
                     query()[:4]+b'\0\2'+query()[6:],b'\0'*17,query()[:-2]]:
            with self.assertRaises(ValueError):dns_message(data)

    def test_wrong_source_service_requires_review(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'.dns.source';p.write_text('http://52.86.141.106/check\n\neg:\nhttp://52.86.141.106/check/url=google.com')
            self.assertEqual(source_url(p),'http://52.86.141.106/check')
            p.write_text('http://127.0.0.1/admin')
            with self.assertRaises(ValueError):source_url(p)

    def test_page_escapes_domain_and_reason(self):
        page=render('<script>bad</script>','<img src=x onerror=alert(1)>',True)
        self.assertNotIn('<script>',page);self.assertIn('&lt;script&gt;',page)
        self.assertNotIn('<img src=x',page);self.assertIn('This site is blocked',page)

    def test_block_explanation_survives_recent_history_eviction(self):
        d=Decisions('test')
        blocked=d.record('neverssl.com',{'verdict':'bad','reason':'local blocklist','available':True},'192.168.100.100')
        for i in range(250):d.record(str(i)+'.example.com',{'verdict':'good','reason':'clean','available':True},'192.168.100.100')
        self.assertNotIn(blocked,d.history)
        self.assertEqual(d.blocked_latest['neverssl.com'],blocked)

    def test_restore_preserves_original_times_reasons_and_counts(self):
        old={'at':123.5,'domain':'neverssl.com','host':'192.168.100.100','action':'blocked','verdict':'bad','reason':'saved reason','available':True}
        d=Decisions('test');d.retain(old)
        self.assertEqual(d.blocked_latest['neverssl.com']['at'],123.5)
        self.assertEqual(d.history[0],old);self.assertEqual(d.counts['blocked'],1)
        d.record('neverssl.com',{'verdict':'unavailable','reason':'timeout','available':False},'192.168.100.100')
        self.assertIn('neverssl.com',d.blocked_latest)
        d.record('neverssl.com',{'verdict':'good','reason':'changed verdict','available':True},'192.168.100.100')
        self.assertNotIn('neverssl.com',d.blocked_latest)


if __name__=='__main__':unittest.main()
