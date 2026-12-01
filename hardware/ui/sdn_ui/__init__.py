"""Shared SDN workspace UI; the trace backend remains a separate Ryu application."""

VERSION = '1.2.0'
WORKSPACES = {
    'hub': {'name': 'SDN Lab', 'owner': 'SDN team', 'host': 'sdn.dhcp.win', 'port': 8800, 'app': 'Team workspace'},
}
# Everything is served on the single team site; the old per-person hostnames redirect here at nginx.
FEATURES = {'hub': ['trace', 'dns', 'dhcp', 'ai', 'pipeline', 'changes', 'monitoring']}
