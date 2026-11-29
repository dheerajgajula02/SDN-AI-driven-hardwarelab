"""Read only Ryu port descriptions and the authorized Cisco router CLI."""
import concurrent.futures
import json
import os
import pathlib
import re
import select
import subprocess
import time
import urllib.request

from .inventory import validate
from .routing import parse_interfaces, parse_routes

ROUTER_COMMANDS = ['terminal length 0', 'show ip interface brief', 'show ip route', 'show ip policy']


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('REST redirects are not allowed')


def router_ssh(project):
    """Pinned host key, fixed .60 target, and a fixed read-only command list."""
    project = pathlib.Path(project)
    path = project / 'machine-access.txt'
    if path.stat().st_mode & 0o077:
        raise ValueError('Credential file must have private permissions')
    credentials = dict(line.split(': ', 1) for line in path.read_text().splitlines() if ': ' in line)
    password = credentials['Password']
    env = os.environ.copy()
    env['SSHPASS'] = password
    command = ['sshpass', '-e', 'ssh', '-tt', '-o', 'ConnectTimeout=6',
               '-o', 'NumberOfPasswordPrompts=1', '-o', 'StrictHostKeyChecking=yes',
               '-o', 'UserKnownHostsFile=' + str(project / 'known_hosts'),
               '-o', 'PreferredAuthentications=password,keyboard-interactive',
               '-o', 'PubkeyAuthentication=no',
               '-o', 'KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group1-sha1',
               '-o', 'HostKeyAlgorithms=+ssh-rsa',
               '-o', 'Ciphers=+aes128-cbc,3des-cbc,aes256-cbc',
               credentials['Username'] + '@10.200.0.60']
    process = subprocess.Popen(command, env=env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        def send(value):
            process.stdin.write((value + '\n').encode())
            process.stdin.flush()

        def receive():
            pending = ''
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if select.select([process.stdout], [], [], .1)[0]:
                    chunk = os.read(process.stdout.fileno(), 65536).decode(errors='replace')
                    if not chunk:
                        break
                    pending += chunk
                    if re.search(r'Password:\s*$', pending, re.I):
                        send(password)
                        pending = ''
                    if re.search(r'SDN_Internet_Router[>#]\s*$', pending):
                        return pending.replace(password, '[REDACTED]')
                elif process.poll() is not None:
                    break
            raise TimeoutError('Router CLI prompt timed out')

        banner = receive()
        if banner.rstrip().endswith('>'):
            send('enable')
            receive()
        outputs = {}
        for command in ROUTER_COMMANDS:
            send(command)
            value = receive().replace('\r', '')
            if 'Invalid input' in value:
                raise ValueError('Router rejected a read-only command')
            outputs[command] = value
        return outputs
    finally:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def router_snapshot(outputs):
    policy = []
    for line in outputs['show ip policy'].splitlines():
        if re.match(r'^(?:GigabitEthernet|FastEthernet|Vlan|Serial|Tunnel)\S*\s+\S+', line.strip()):
            policy.append(line.strip())
    return {'observed_at': time.time(),
            'interfaces': parse_interfaces(outputs['show ip interface brief']),
            'routes': parse_routes(outputs['show ip route']), 'policy_routing': policy,
            'source': 'read-only Cisco SSH', 'raw': outputs}


class Collector:
    def __init__(self, nsot, project, read_router=None):
        validate(nsot)
        self.n = nsot
        self.project = pathlib.Path(project)
        self.read_router = read_router or (lambda: router_ssh(self.project))

    def get(self, path):
        # The inventory validation fixes .70:8080; never accept caller-provided URLs.
        if not re.fullmatch(r'/stats/(?:switches|portdesc/\d+|flow/\d+)', path):
            raise ValueError('Only read-only Ryu statistics paths are supported')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open('http://10.200.0.70:8080' + path, timeout=5) as response:
            return json.load(response)

    def collect(self, include_flows=False):
        snapshot = {'started_at': time.time(), 'switches': {}, 'router': {}}
        connected = set(self.get('/stats/switches'))

        def switch(item):
            name, sw = item
            dp = int(sw['dpid'], 16)
            record = {'connected': dp in connected, 'ports': []}
            if record['connected']:
                try:
                    record['ports'] = self.get('/stats/portdesc/' + str(dp))[str(dp)]
                except Exception as error:
                    record['error'] = type(error).__name__
            record['observed_at'] = time.time()
            if include_flows:
                if record['connected']:
                    try:
                        record['flows'] = self.get('/stats/flow/' + str(dp))[str(dp)]
                    except Exception as error:
                        record['flow_error'] = type(error).__name__
                else:
                    record['flow_error'] = 'DatapathDisconnected'
                record['flows_observed_at'] = time.time()
            return name, record

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(switch, item) for item in self.n['switches'].items()]
            router = pool.submit(self.read_router)
            for future in futures:
                name, record = future.result()
                snapshot['switches'][name] = record
            try:
                snapshot['router'] = router_snapshot(router.result())
            except Exception as error:
                # Never leak authentication material via an API exception message.
                snapshot['router'] = {'observed_at': time.time(), 'error': type(error).__name__,
                                      'interfaces': {}, 'routes': [], 'policy_routing': []}
        snapshot['finished_at'] = time.time()
        return snapshot

