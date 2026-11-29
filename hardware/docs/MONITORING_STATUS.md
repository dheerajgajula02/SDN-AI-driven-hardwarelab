# SDN monitoring deployment

Status: deployed and verified. Public entry: **https://sdn.dhcp.win/monitoring/**. Use the existing shared SDN login; the same session works across all four SDN sites and Grafana.

## Device coverage

| Device | Management IP | Collection |
|---|---|---|
| Internet router | 10.200.0.60 | Read-only SNMP: system, interfaces/LAN/WAN, IP/routing counters, CPU/memory/environment where exposed |
| Arista 2 | 10.200.0.61 | Ryu/OpenFlow statistics plus read-only SNMP chassis/interface/sensor data |
| OVS 2 | 10.200.0.62 | Ryu/OpenFlow plus node exporter: host resources, services, NIC/disk/process counters |
| OVS 1 | 10.200.0.63 | Ryu/OpenFlow plus node exporter |
| Arista 1 | 10.200.0.64 | Ryu/OpenFlow plus read-only SNMP chassis/interface/sensor data |
| HP 1 | 10.200.0.65 | Ryu/OpenFlow plus read-only SNMP hardware/interface data |
| Management switch | 10.200.0.69 | Fixed read-only SSH commands: uptime/version, CPU, memory, interfaces, environment |
| Controller | 10.200.0.70 | Node exporter, Ryu service/API state and collection health |

**Do not poll .69 with SNMP.** Broad walks correlated with repeated address-error crashes in its legacy IOS. Its new SNMP community was removed, and the collector rejects that target. SSH collection is working. [Incident evidence](MONITORING_INCIDENT.md) records the observations and workaround; the exact firmware defect has not been isolated.

## Placement and data path

- Controller service: `sdn-monitoring.service`, code `/home/sdn/dj/sdn-monitoring`.
- Shared physical inventory: `/home/sdn/dj/hardware-bootstrap/nsot.json`.
- Collector: `10.9.8.126:9160`, authenticated `/metrics`, `/snapshot`, `/health`; private NetBird access only.
- Prometheus: `10.9.8.99:9090`, added job `sdn_hardware`, 30-second SDN scrapes; existing jobs preserved.
- Grafana: `10.9.8.238:3000`, new organization **SDN Hardware** (ID 2), datasource UID `sdn-prometheus`, folder UID `sdn-hardware`, dashboard UID `sdn-hardware-overview`.
- GCP nginx proxies `/monitoring/` to the authenticated hub UI on controller port 8800. The hub validates the existing shared SDN session and uses a private Grafana Viewer token. No second Grafana login is needed.
- The public proxy permits the SDN dashboard and its read-only resource APIs; Prometheus queries must match the dashboard's explicit SDN-scoped allowlist. Administrative APIs, other dashboards, raw Prometheus proxying and writes are blocked.

Every metric has `project="sdn-hardware"` and an `sdn_` name. Every dashboard expression selects that project. Traditional-lab dashboards/datasources remain in the existing Grafana organization; existing Prometheus scrape configurations are retained.

## What is retained

Raw responses are appended privately under `/home/sdn/dj/sdn-monitoring/raw/YYYY-MM-DD.jsonl.gz`; `latest.json` is replaced atomically. Records include inventory identity, collection/observation times, full collected Ryu/host/SNMP/SSH responses and factual failure metadata. Original unusual counters remain unchanged. SSH raw sessions are retained with authentication material redacted.

Collection runs again 15 seconds after each completed cycle; appliance/management reads occur every fourth cycle, normally about once per minute. Prometheus retains seven days according to its existing setting. Its existing VM has a 6 GB root disk and about 4.2 GB free at acceptance. The approximately 54,000 SDN series use a 30-second scrape interval for storage headroom; the collector continues to retain every raw cycle. Existing jobs keep their original sampling intervals. Raw archives are not automatically deleted. Storage/freshness are visible in host metrics and should be reviewed as the archive grows.

Prometheus uses floating-point samples, so the raw JSON archive is authoritative for exact large integer values. Derived CPU percentages, rates, memory ratios, temperatures and uptime do not replace original counters. Missing reads have explicit failure indicators; unknown link/connection state is `-1`. Unsupported fields are not fabricated. Ryu's recent port events are retained as reported by its bounded source buffer.

The dashboard shows all eight inventory devices, five connected OpenFlow switches, four SNMP appliances, SSH management health, ports/links, byte/packet rates, errors/drops, flow rules/counters, host resources/services, supported CPU/memory/temperature/fan data and source freshness. The large raw SNMP table is collapsed until expanded.

Forwarding remains intentionally closed. The collector installs no OpenFlow rules, forwarding app, link shutdown or AI response. Empty Arista/OVS flow tables and HP's default pipeline are the expected baseline.

## Operate and verify

On the controller:

```sh
sudo systemctl status sdn-monitoring
journalctl -u sdn-monitoring -n 40 --no-pager
sudo systemctl restart sdn-monitoring
```

Node exporters run as `prometheus-node-exporter.service` on .62/.63/.70 and bind only each machine's management IP on port 9100. Four appliance SNMP communities are read-only; Cisco/Arista source ACLs restrict the new community to the controller. Credentials remain private and are never part of this report.

From this workspace:

```sh
python3 -m unittest tests.test_monitoring tests.test_monitoring_proxy tests.test_legacy_monitoring -v
python3 tools/verify_monitoring.py
python3 tools/test_monitoring_public.py
```

`tools/publish_monitoring_dashboard.py` updates only the SDN dashboard. The generated definition is `deploy/grafana/sdn-hardware-overview.json`. Query changes must also regenerate `sdn_ui/monitoring_queries.json`. After an NSOT change, restart the collector so it reloads the inventory.

Private deployment/audit records are in `setup-evidence/monitoring-*.json`. Controller evidence is also saved at `/home/sdn/dj/sdn-monitoring/evidence/20261115T055714_sdn_monitoring`. Final desktop evidence and the checklist: [three visually verified screenshots and results](evidence/20261115T055714_sdn_monitoring/README.md). Validation passed: 35 local tests, 13 controller tests, 15 backend acceptance checks, 17 public authentication/isolation/logout checks, SSH logins on all eight machines, and preservation of 28 prior nginx configurations. AI integration, Jenkins and the TA-dependent DevOps pipeline remain separate work.

A subsequent [timestamp-aligned source-value audit](evidence/20261115T055714_sdn_monitoring/VALUE_AUDIT.md) compared original numeric observations, complete exported samples and Grafana results. No unexpected mismatches remained; 18 large-integer precision differences are explicitly documented. [Interview choices and tradeoffs](MONITORING_INTERVIEW_NOTES.md) are saved for review.
