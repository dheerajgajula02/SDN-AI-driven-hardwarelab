"""Read-only SSH fallback for the legacy management switch's crashing SNMP agent.

Never issue SNMP requests to .69: observed IOS address-error reboots stopped
while collection was paused. Preserve the previous raw SNMP observations.
"""
import os
import pathlib
import re
import select
import subprocess
import time

COMMANDS = ['terminal length 0', 'show version', 'show processes cpu',
            'show memory statistics', 'show interfaces', 'show env all']

def management_ssh(project):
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
               credentials['Username'] + '@10.200.0.69']
    process = subprocess.Popen(command, env=env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    transcript = []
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
                    transcript.append(chunk.replace(password, '[REDACTED]'))
                    pending += chunk
                    if re.search(r'Password:\s*$', pending, re.I):
                        send(password)
                        pending = ''
                    if re.search(r'SDN_Final_MGMT[>#]\s*$', pending):
                        return pending.replace(password, '[REDACTED]')
                elif process.poll() is not None:
                    break
            raise TimeoutError('Management switch CLI prompt timed out')

        banner = receive()
        if banner.rstrip().endswith('>'):
            send('enable')
            receive()
        outputs = {}
        for command in COMMANDS:
            send(command)
            value = receive().replace('\r', '')
            if 'Invalid input' in value:
                raise ValueError('Management switch rejected a read-only command')
            outputs[command] = value
        outputs['_raw_session'] = ''.join(transcript)
        return outputs
    except Exception as error:
        error.raw_transcript = ''.join(transcript)
        raise
    finally:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()



def poll(project='/etc/sdn/devices'):
    started = time.time()
    try:
        body = management_ssh(project)
        return {'device': 'management_switch', 'source': 'ssh', 'ok': True,
                'started_at': started, 'observed_at': time.time(), 'outputs': body,
                'snmp_disabled_reason': 'legacy_ios_snmp_agent_address_error_reboot'}
    except Exception as e:
        return {'device': 'management_switch', 'source': 'ssh', 'ok': False,
                'started_at': started, 'observed_at': time.time(),
                'error': type(e).__name__, 'partial_body': getattr(e, 'raw_transcript', ''),
                'snmp_disabled_reason': 'legacy_ios_snmp_agent_address_error_reboot'}


def metrics(m, record):
    labels = {'device': 'management_switch'}
    m.add('sdn_device_reachable', record['ok'], dict(labels, source='ssh'))
    m.add('sdn_source_collection_success', record['ok'], dict(labels, source='ssh'))
    m.add('sdn_source_observation_timestamp_seconds', record['observed_at'], dict(labels, source='ssh'))
    m.add('sdn_snmp_polling_enabled', 0, labels)
    if not record['ok']:
        return
    outputs = record['outputs']
    version = outputs.get('show version', '')
    uptime = re.search(r'uptime is ([^\n\r]+)', version)
    if uptime:
        factors = {'year':31536000,'week':604800,'day':86400,'hour':3600,'minute':60,'second':1}
        seconds = sum(int(n)*factors[unit] for n,unit in re.findall(r'(\d+) (year|week|day|hour|minute|second)s?',uptime.group(1)))
        m.add('sdn_device_uptime_seconds',seconds,labels)
    cpu = re.search(r'one minute:\s*(\d+)%',outputs.get('show processes cpu',''))
    if cpu:
        m.add('sdn_device_cpu_utilization_percent',int(cpu.group(1)),dict(labels,sensor='cli_one_minute'))
    for match in re.finditer(r'^\s*(Processor|I/O)\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)',outputs.get('show memory statistics',''),re.M):
        pool,total,used,free=match.groups()
        m.add('sdn_device_storage_size_bytes',int(total),dict(labels,pool=pool))
        m.add('sdn_device_storage_used_bytes',int(used),dict(labels,pool=pool))
    interface=None
    for line in outputs.get('show interfaces','').splitlines():
        match=re.match(r'^(\S+) is ([^,]+), line protocol is (\w+)',line)
        if match:
            interface,admin,oper=match.groups()
            m.add('sdn_interface_oper_status',1 if oper=='up' else 2,dict(labels,interface=interface))
            m.add('sdn_interface_admin_status',2 if 'administratively down' in admin else 1,dict(labels,interface=interface))
        if interface:
            for pattern,family in [(r'packets input,\s*(\d+) bytes','receive_octets_total'),(r'packets output,\s*(\d+) bytes','transmit_octets_total'),(r'(\d+) input errors','receive_errors_total'),(r'(\d+) output errors','transmit_errors_total')]:
                match=re.search(pattern,line)
                if match:
                    m.add('sdn_interface_'+family,int(match.group(1)),dict(labels,interface=interface),kind='counter')
    temperature=re.search(r'Temperature Value:\s*(\d+)',outputs.get('show env all',''),re.I)
    if temperature:
        m.add('sdn_sensor_temperature_celsius',int(temperature.group(1)),dict(labels,sensor='system'))
    for component, status in re.findall(r'^(FAN|TEMPERATURE) is (.+)$',outputs.get('show env all',''),re.M):
        m.add('sdn_hardware_component_ok',int(status.strip()=='OK'),dict(labels,component=component.lower()))
