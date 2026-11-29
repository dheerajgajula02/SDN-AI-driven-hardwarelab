import unittest
from pathlib import Path
from sdn_monitor.server import Metrics, snmp_poll
from sdn_monitor import legacy_cli


class LegacyMonitoring(unittest.TestCase):
    def test_crashing_management_agent_cannot_be_queried_via_snmp(self):
        with self.assertRaises(ValueError):
            snmp_poll('management_switch', {'ip': '10.200.0.69', 'driver': 'ios'}, Path('/unused'))
        with self.assertRaises(ValueError):
            snmp_poll('renamed', {'ip': '10.200.0.69', 'driver': 'ios'}, Path('/unused'))

    def test_legacy_cli_reports_cpu_memory_uptime_and_interface_observations(self):
        m=Metrics()
        r={'ok':True,'observed_at':123,'outputs':{
            'show version':'SDN_Final_MGMT uptime is 3 hours, 24 minutes',
            'show processes cpu':'CPU utilization for five seconds: 5%/0%; one minute: 9%; five minutes: 3%',
            'show memory statistics':'Processor    4335930    68179408    32414332    35765076    34321404    16768896',
            'show interfaces':'FastEthernet1/0/47 is up, line protocol is up (connected)\n 42 packets input, 1024 bytes\n 0 input errors, 0 CRC',
            'show env all':'FAN is OK\nTEMPERATURE is OK'}}
        legacy_cli.metrics(m,r)
        text=m.text()
        self.assertRegex(text,r'sdn_device_uptime_seconds\{[^\n]+ 12240')
        self.assertRegex(text,r'sdn_device_cpu_utilization_percent\{[^\n]+ 9')
        self.assertRegex(text,r'sdn_device_storage_used_bytes\{[^\n]+ 32414332')
        self.assertRegex(text,r'sdn_interface_receive_octets_total\{[^\n]+ 1024')
        self.assertRegex(text,r'sdn_snmp_polling_enabled\{[^\n]+ 0')


if __name__=='__main__':unittest.main()
