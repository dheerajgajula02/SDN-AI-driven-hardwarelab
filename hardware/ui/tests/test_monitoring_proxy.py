import json
import unittest

from sdn_ui.monitoring import allowed


class MonitoringProxy(unittest.TestCase):
    def test_login_return_target_cannot_leave_the_monitoring_site(self):
        from sdn_ui.server import safe_return_path
        self.assertEqual(safe_return_path('/monitoring/'), '/monitoring/')
        for value in ['https://outside.invalid/', '//outside.invalid/', '/other', '/monitoring/\r\nLocation: bad']:
            self.assertEqual(safe_return_path(value), '/')
    def test_only_read_operations_and_sdn_dashboard_are_routed(self):
        self.assertTrue(allowed('/api/dashboards/uid/sdn-hardware-overview', 'GET'))
        self.assertTrue(allowed('/api/ds/query', 'POST'))
        self.assertFalse(allowed('/api/dashboards/db', 'POST'))
        self.assertFalse(allowed('/api/admin/users', 'GET'))
        self.assertFalse(allowed('/api/dashboards/uid/lab3-prometheus-overview', 'GET'))
        self.assertTrue(allowed('/apis/dashboard.grafana.app/v2beta1/namespaces/org-2/dashboards/sdn-hardware-overview/dto', 'GET'))
        self.assertFalse(allowed('/apis/dashboard.grafana.app/v2beta1/namespaces/org-1/dashboards/old-lab/dto', 'GET'))
        self.assertFalse(allowed('/apis/dashboard.grafana.app/v2beta1/namespaces/org-2/dashboards/sdn-hardware-overview', 'DELETE'))

    def test_no_unscoped_prometheus_proxy_is_exposed(self):
        self.assertFalse(allowed('/api/datasources/proxy/uid/sdn-prometheus/api/v1/query', 'GET'))

    def test_dashboard_expression_allowlist_is_project_scoped(self):
        from pathlib import Path
        values = json.loads((Path(__file__).resolve().parents[1] / 'sdn_ui/monitoring_queries.json').read_text())
        self.assertGreater(len(values), 20)
        self.assertTrue(all('project="sdn-hardware"' in value for value in values))
        self.assertNotIn('sum(up)', values)
