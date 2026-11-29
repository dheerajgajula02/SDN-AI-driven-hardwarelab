# SDN hardware lab: controller software

This is everything that runs the physical SDN lab: five OpenFlow 1.3 switches (2× Arista, HP, 2× OVS) and one Ryu
controller (10.200.0.70). On the controller this tree is deployed at **`/opt/sdn`**.

## Layout

| Path | What it is |
|---|---|
| `controller/bootstrap/` | Admits only the NSOT switches and installs the protected baseline flows |
| `controller/trace/` | Path trace: BFS over the live topology plus a router lookup, cross-checked against installed flows (`/lab9/trace`) |
| `controller/dhcp/` | DHCP: broadcast-to-unicast rewrite at the edge, steered hop by hop to the router (Walker) |
| `controller/gateway/` | Gateway: unicast ARP and ICMP to 192.168.100.1 along OVS1 → OVS2 → Arista2 |
| `controller/dns/` | DNS filter inside Ryu: verdict lookup, block page, allow-and-log fallback |
| `dns-filter/` | Standalone DNS filter app (Sang); not loaded in production |
| `ui/` | Web UI at https://sdn.dhcp.win: trace, topology, NSOT, DHCP, DNS, events, monitoring, AI actions, DevOps pipeline |
| `analyst/` | AI analyst: read-only JSON findings, Jev action selection, simulated HITL/AUTO workflow |
| `monitoring/` | Telemetry collector for Prometheus/Grafana (raw records kept unaltered) |
| `nsot-feed/` | Read-only NSOT over NetBird (10.9.8.126:8810) for the DevOps gate |
| `b4-gate/` | DevOps pipeline: Jenkins `sdn-hardware/flow-validation` on Boulder + REST API (:8787) |
| `deploy/systemd/` | Unit files installed in `/etc/systemd/system/` |
| `docs/` | Design and status notes |
| `tests/fixtures/` | Shared test NSOT (tests never read live config) |

## Config and data (not in git)

| Path | Contents |
|---|---|
| `/etc/sdn/nsot.json` | The single source of truth, loaded by every app and the NSOT feed |
| `/etc/sdn/sdn.env` | AI gateway settings and keys (600) |
| `/etc/sdn/dns.source` | DNS verdict service |
| `/etc/sdn/devices/` | Read-only SSH logins for the router and management switch (600) |
| `/etc/sdn/monitoring/` | Prometheus scrape token and SNMP settings (700) |
| `/var/lib/sdn/ui/` | UI logins (hashed), sessions, AI approval state |
| `/var/lib/sdn/monitoring/raw/` | Raw telemetry archive |
| `/var/lib/sdn/{dns,trace,analyst}/` | App state, test manifests, analyst runs and evidence |
| `/var/lib/sdn/archive/` | The previous folder layout, kept for reference |

## Services

| Unit | Runs |
|---|---|
| `ryu` | `ryu-manager` with bootstrap, ofctl_rest, trace, DHCP, gateway, DNS (OpenFlow :6653, REST :8080) |
| `sdn-ui` | Web UI on NetBird 10.9.8.126:8800, proxied by GCP nginx as sdn.dhcp.win |
| `sdn-monitoring` | Collector on 10.9.8.126:9160 |
| `sdn-nsot-feed` | NSOT feed on 10.9.8.126:8810 |

Python: Ryu and the UI use the venv at `/home/sdn/ryu`. Monitoring, the analyst and the NSOT feed use the system
`python3`.

## Deploy

```bash
rsync -a --delete --exclude __pycache__ ./ /opt/sdn/       # as sdn
sudo cp deploy/systemd/*.service /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemctl restart ryu sdn-ui sdn-monitoring sdn-nsot-feed
```

Restarting `ryu` reconnects all five switches. Bootstrap never deletes flows, and each app reinstalls its own rules.

## Tests

```bash
cd /opt/sdn/controller/trace && /home/sdn/ryu/bin/python -m unittest discover -s tests   # same for gateway, dhcp
cd /opt/sdn/controller/dns && PYTHONPATH=../gateway /home/sdn/ryu/bin/python -m unittest discover -s tests
cd /opt/sdn/ui && /home/sdn/ryu/bin/python -m unittest discover -s tests
cd /opt/sdn/monitoring && python3 -m unittest discover -s tests
cd /opt/sdn/analyst && PYTHONPATH=../ui python3 -m unittest discover -s tests
```

## Not in this tree

- The DNS block-page endpoint runs on OVS1 (10.200.0.62), deployed separately from `controller/dns/block_page/`.
- Walker's in-progress AI experiments stay in his scratch folder, `/home/sdn/walker/b1`.
- REST paths and flow-cookie values keep their original names (`/walker/dhcp/status`, `/dj/dns/status`, `0x444A…`),
  because switches and clients already use them.
