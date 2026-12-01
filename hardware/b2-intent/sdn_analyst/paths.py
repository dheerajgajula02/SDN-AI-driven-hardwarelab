"""Where the analyst reads shared SDN config/data and writes its runs.

Production uses the standard layout (/etc/sdn, /var/lib/sdn, /opt/sdn). Passing a
root directory gives the self-contained test layout used by the unit tests.
"""
from pathlib import Path


class Layout:
    def __init__(self, root=None):
        if root is None:
            self.nsot = Path('/etc/sdn/nsot.json')
            self.env = Path('/etc/sdn/sdn.env')
            self.monitoring_latest = Path('/var/lib/sdn/monitoring/raw/latest.json')
            self.monitoring_queries = Path('/opt/sdn/ui/sdn_ui/monitoring_queries.json')
            self.grafana_token = Path('/var/lib/sdn/ui/grafana-viewer-token')
            self.runs = Path('/var/lib/sdn/analyst/runs')
            self.run_lock = Path('/var/lib/sdn/analyst/.run-lock')
        else:
            root = Path(root)
            self.nsot = root / 'hardware-bootstrap/nsot.json'
            self.env = root / '.env'
            self.monitoring_latest = root / 'sdn-monitoring/raw/latest.json'
            self.monitoring_queries = root / 'sdn-ui/sdn_ui/monitoring_queries.json'
            self.grafana_token = root / 'sdn-ui/private/grafana-viewer-token'
            self.runs = root / 'sdn-analyst/runs'
            self.run_lock = root / 'sdn-analyst/.run-lock'
