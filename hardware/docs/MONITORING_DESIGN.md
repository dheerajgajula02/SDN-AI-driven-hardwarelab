# SDN monitoring: reuse of the Boulder lab

**Status: explored and designed for discussion; nothing deployed.** The user authorized inspection of Boulder and its monitoring lab, and wants to choose the implementation details together. Existing lab devices, monitoring services and Jenkins were not reconfigured. No AI calls, threat injection or data-link shutdowns were performed.

**User clarification: collect and preserve what the devices actually report.** Retain original values and complete collected records, including unusual counters, with source identity and timestamps. Do not discard, alter, suppress or substitute values because they look questionable. Collection failures must be recorded as failures rather than fabricated measurements. Any derived Prometheus series or later AI view is additional to the raw observations, never a replacement. AI interpretation, filtering and response logic are outside the current monitoring-design scope.

**User requirement: separate SDN monitoring from the existing labs.** Give SDN its own Grafana dashboard/folder and distinct Prometheus jobs and project labels. Every SDN observation, including raw records and events, must carry a consistent SDN project identity. All SDN dashboard panels, recording/alerting rules and future AI metric/event queries must explicitly select that identity; never use an unscoped query that mixes the traditional lab into the SDN evidence. Preserve existing jobs/dashboards. Sharing the existing Prometheus/Grafana servers does not mean sharing an undifferentiated dataset. Label isolation is a query/data-organization requirement, not a claim of separate security tenancy.

Illustrative naming for discussion: `project="sdn-hardware"`, jobs such as `sdn_openflow` and `sdn_host`, and an `SDN Hardware` Grafana folder/dashboard. These spellings are proposed examples; the user has approved the separation requirement, not these exact names. A future AI reader must be constrained by backend-enforced SDN scope, rather than relying on the model to remember a filter. This isolates projects without changing or dropping any raw SDN measurement.

## What is already running

The source project is `/home/dheeraj/advancedNetman/lab1` on `boulderserver`, NetBird `10.9.8.182`, Tailscale `100.96.78.56`. It is a live production lab; inspect and reuse selected designs without editing or restarting it.

| Component | Verified endpoint / source | Observation |
|---|---|---|
| Advanced Netman Prometheus | `http://10.9.8.99:9090` | Targets API responds; SNMP, gNMI, self-monitoring and `ts_monitors` scrape targets are Up. Runtime retention is one week. |
| Advanced Netman Grafana | `http://10.9.8.238:3000` | Health API responds with database OK. Dashboard/datasource APIs return 401 without credentials, so their current contents were not claimed verified. |
| Existing event/topology API | `http://10.9.8.238:8090` | Health responds OK with database `datalake`; topology endpoint returns nodes, edges and metadata. |
| Boulder SNMP exporter | `http://10.9.8.182:9116/metrics` | Responds with 253 sample lines at inspection. Source `automation/snmp_exporter.py` polls uptime, CPU, interface status and byte counters. |
| Boulder gNMI exporter | `http://10.9.8.182:9804/metrics` | Responds with 756 sample lines. Source `automation/gnmic.yml` samples interface counters/state every 10 seconds. |
| General monitoring Prometheus | `http://10.9.8.227:9090` | Also reachable; serves a different, broader set of jobs. It is an alternative, not another required SDN store. |
| Other Grafana peer | `http://10.9.8.7:3000` | Health responds; not selected as the Advanced Netman project dashboard host. |
| SDN Ryu | `http://10.200.0.70:8080` | Read-only port statistics are available for all five OpenFlow switches, covering their 12 known data ports. Flow statistics also respond. |
| SDN controller overlay | NetBird `10.9.8.126` | Interface verified. **Tailscale is not installed on the controller.** This does not prevent a NetBird monitoring path. |
| Local Debian overlays | NetBird `10.9.8.205`, Tailscale `100.123.249.13` | Both memberships verified. Existing general Prometheus already scrapes this machine's node exporter over NetBird. |
| SDN Linux host metrics | `.62`, `.63`, `.70` | No TCP 9100 listener and the conventional `prometheus-node-exporter` unit is inactive. This does not rule out another custom host-metrics mechanism. |

The old production documentation refers to LAN addresses `10.0.0.95` for Prometheus and `10.0.0.58` for Grafana. The named NetBird endpoints above were tested directly; no new routes into that LAN are required for the proposed path. **Both local Debian and the physical controller successfully reached Prometheus, Grafana and the event API over NetBird.** Reverse access from the Prometheus VM to the future exporter still needs verification once its location, port and access policy are chosen.

Two differences between files and runtime matter: the repository's optional Compose example listens on 9095, but that Boulder endpoint did not respond; the live lab uses its dedicated Prometheus VM on 9090. The SNMP script/test inventory names nine devices, while the live CPU query currently returns thirteen traditional-lab device series. Generate the SDN inventory from our NSOT rather than copying either list.

## What can be reused

All paths in this table are under Boulder `/home/dheeraj/advancedNetman/lab1`.

| Existing piece | Reuse for SDN | Adaptation needed |
|---|---|---|
| `automation/snmp_exporter.py` | Polling, health/uptime/interface metric concepts | Replace hard-coded virtual hosts with the physical NSOT; validate vendor OIDs/authentication. Preserve missing-data status instead of defaulting absent counters to zero or missing state to Down. |
| `automation/gnmic.yml` and `automation/telemetry/edge_gnmi_server.py` | Streaming-to-Prometheus pattern and normalized interface counters | Some existing gNMI telemetry comes from a custom Linux-backed shim. Do not assume native gNMI/OpenConfig support on the physical HP/Cisco/old EOS versions. |
| `visualization/grafana/dashboards/lab3-prometheus-overview.json` | Availability, CPU, uptime, rates, errors/discards panels | Scope queries to the SDN project and use our device/port identities. Physical CPU/ASIC measurements must not be inferred from the old container-host CPU behavior. |
| `visualization/grafana/dashboards/lab3-network-topology.json` and topology API | NSOT links, endpoint status, freshness and topology display | Use our six data links and designated Arista1–HP1 standby link. Our existing trace UI already supplies the physical graph. |
| `visualization/grafana/provisioning/datasources/lab3-datasources.yml` | Prometheus metrics plus event-store API pattern | Add separately scoped SDN views; do not replace current datasources or dashboards. Live Grafana provisioning remains unverified without authenticated access. |
| Syslog/trap synchronization and data-lake integration | Event history and correlation | Select and authorize SDN event ingestion separately. A working data-lake health check is not proof that our SDN events are already arriving. |
| `tests/integration/verify_prometheus.py`, telemetry and dashboard tests | Layered acceptance checks | Replace fixed host lists and assertions with expected SDN coverage; do not run original production tests that may invoke deployment/fault helpers. |

Do not copy the old Grafana embedding proxy's unauthenticated read access into the public SDN UI. Reuse the existing authenticated DJ UI and a restricted backend query path, or link to an authenticated Grafana dashboard. The current UI's raw Ryu write API remains unexposed.

## Proposed architecture — to choose together

**Recommendation:** put a small, read-only SDN collector on the controller, under `/home/sdn/dj/monitoring`, and reuse the Advanced Netman Prometheus/Grafana VMs. This is a recommendation, not a deployed or user-approved placement decision.

The controller already knows the physical NSOT, has the lab's management access, runs Ryu, and has NetBird. A single exporter endpoint avoids giving the remote Prometheus VM routes to every physical management address. The alternative is the local Debian machine, which can already reach Ryu and both overlays; it adds dependence on this development workstation remaining available.

The following arrows show **read requests**; metrics return in the other direction:

```mermaid
flowchart LR
  subgraph Physical[Physical lab and management network]
    S[Five OpenFlow switches]
    R[Ryu on controller .70]
    C[Proposed read-only SDN collector]
    H[Linux host metrics - optional phase]
    V[Vendor and router health - optional phase]
    R -->|OpenFlow statistics| S
    C -->|Local read-only REST| R
    C -.->|Host exporter reads| H
    C -.->|Verified SNMP or native reads| V
  end
  P[Existing Prometheus .99] -->|Scrape over NetBird| C
  G[Existing Grafana .238] -->|PromQL queries| P
  A[Future AI evidence builder] -->|Bounded historical queries| P
  A -->|Structured snapshot and events| C
```

Prometheus normally pulls metrics over HTTP; it need not receive a new push from each switch. Grafana queries Prometheus, and the AI consumer can query the same measurements without scraping dashboard images. These roles follow the [Prometheus architecture](https://prometheus.io/docs/introduction/overview/) and [Grafana Prometheus datasource](https://grafana.com/docs/grafana/latest/datasources/prometheus/) documentation.

No Pushgateway, second time-series database or new Jenkins job is needed merely to establish this proposed monitoring path. A Pushgateway would be a separate design choice, not the default way to collect continually available device metrics; see [Prometheus guidance](https://prometheus.io/docs/practices/pushing/).

### A. SDN telemetry available now

Read from the existing Ryu control path:

- Datapath connectivity and last observation time.
- Port administrative/operational state and raw received/transmitted packets/bytes, errors and drops, filtered/mapped using NSOT interface names and OpenFlow port numbers.
- Topology/link health from both endpoints. One endpoint Down is sufficient; missing/stale evidence is Unknown. The standby link being quiet is not a fault.
- Flow tables, priorities, actions, cookies and durations, with ownership derived from the applications' agreed inventory rather than guessed from a cookie.
- Existing Ryu port-status events and trace/flow-comparison results.

The current collector supports inventory/port descriptions and optional flows; it does **not** yet export Prometheus metrics or collect `/stats/port` continuously. The successful design-time GETs prove access to that source, not an implemented monitoring service.

Store bounded aggregate metrics in Prometheus: per-device/table counts, classified rule counts, per-port cumulative counters and collector health. Keep complete matches/actions, detailed action history and events in a bounded private structured snapshot/history path. Avoid unbounded per-flow/source-IP/port-pair Prometheus labels. Metric names should carry units and cumulative values should be represented as counters; see [metric conventions](https://prometheus.io/docs/practices/naming/) and [exporter guidance](https://prometheus.io/docs/instrumenting/writing_exporters/).

### B. Host and traditional-device health

After the baseline monitoring design is agreed:

- OVS1, OVS2 and controller: CPU, memory, disk, uptime, relevant process/service health and NIC counters from a read-only host exporter or a deliberately selected existing mechanism.
- Arista1/2 and HP1: chassis CPU/memory/temperature/uptime and physical interface state where the real platform exposes them. Use verified SNMP/native capabilities; the old virtual OIDs are not sufficient evidence.
- Cisco router: management health, LAN/WAN state, errors and resource health; its routing-table observations already have a read-only collector.
- Cisco management switch `.69`: optionally monitor its health and interfaces as management infrastructure. It is not a sixth OpenFlow datapath and must not become an AI forwarding target.

No SNMP/gNMI agents, host exporters, traps, syslog destinations, firewall rules or device configurations were enabled during this exploration. Discover current device capabilities/credentials before choosing any new configuration.

### C. Data quality is part of the design

The live HP default rule in table 100 reported 2,728 packets and **361,359,276,767,182,832 bytes** in one sample. That pairing prompted an investigation note, but the cause and meaning have not been established. **Both reported values must be collected and retained unchanged**, alongside the original record and source/timestamps. This observation is not authority to filter data, replace values, or label the datapath failed. Interpretation and any cross-check policy are separate decisions for later.

The collector needs per-source success/failure and observation/last-success timestamps, original field presence/absence and stable identity. Preserve unsupported sentinels and raw counter values as reported; record derived rates or reset observations separately without rewriting the originals. Prometheus `up` only says its scrape succeeded; a cached exporter can still contain old device data. Record source observation times independently so later consumers can inspect freshness. Missing data must not be fabricated as zero traffic or healthy state.

Port byte/packet rates should use counter deltas over a defined window. Never sum both ends and multiple hops into a supposed unique traffic volume. Keep data-plane and management-plane metrics distinct. Port drops and flow-rule drops have different scopes; zero port drops does not prove forwarding. Do not equate administrative shutdown, carrier failure, controller disconnection and broken packet delivery.

The expected operating state must be explicit: **forwarding is intentionally closed right now**. Empty Arista/OVS flow tables and HP's default drop pipeline must not be presented to the AI as an unexpected attack. The monitoring baseline changes when the team installs forwarding and application rules.

### D. Future consumers — outside the current scope

The monitoring output must retain the collected facts and make them available for a future AI consumer. The following describes available evidence categories, not an approved AI input/filtering strategy:

1. Relevant NSOT device/port/link identities and expected operating mode.
2. A bounded recent window of connectivity, rates, errors/discards, resource health and source freshness.
3. Rule ownership/count changes and selected exact rules supporting a finding.
4. Recent port/syslog/trap events, grouped by affected link/device where appropriate.
5. Previous AI/operator actions and their expiration, so a response is not repeatedly undone or rediscovered.
6. Explicit unknowns, unsupported fields and collection failures.

Prometheus/Grafana provide history and visibility; they do not automatically supply every input needed for B3 scans, unauthorized-flow analysis or causality. Those detectors still need the appropriate flow/packet-event evidence. How a future AI consumer reads, windows or interprets the preserved data will be discussed separately. No AI filtering, inference loop or response behavior is being designed or implemented in this monitoring task.

## Choices to settle before implementation

| Decision | Recommendation / observed starting point | Still open |
|---|---|---|
| Collector placement | Controller `.70`, with local Debian available for development | User chooses the operational collector. No automatic second active collector is proposed. |
| Existing store | Advanced Netman Prometheus `.99` and Grafana `.238` match the source project | Confirm reuse of that pair versus general monitoring `.227`. |
| First scope | Ryu device/link/port/flow telemetry and collection health | Which host/chassis/router/mgmt-switch metrics join the first rollout? |
| Collection timing | Existing lab polls around 10 s and scrapes around 15 s; live retention is one week | Choose timing based on overhead and intended AI detection windows. Fast events can complement slower historical samples. |
| Exporter access | Private NetBird address, fixed read-only endpoints and authorized monitoring peers | Port, authentication and overlay ACL changes require a concrete deployment choice. |
| Grafana presentation | Separate SDN dashboard/query scope, preserving current lab data | Confirm viewer/provisioning credentials or keep the first view inside the authenticated DJ UI. |
| Event storage | Existing data-lake pattern is reusable; a private local event journal is simpler initially | Select the event path and credential requirements; no database migration was chosen. |

## Concrete rollout/checklist for review

- [x] Locate Boulder and the actual Advanced Netman project.
- [x] Inspect existing monitoring source/configuration without executing production automation.
- [x] Verify Prometheus, Grafana, source exporters and event/topology API health.
- [x] Verify all five SDN port-stat sources and inspect flow-counter quality.
- [x] Document the controller's actual overlay membership and Linux-exporter status.
- [ ] Choose collector/store/scope and access details together.
- [x] Verify controller-to-Prometheus/Grafana/event-API reachability over NetBird (all three HTTP 200).
- [ ] Verify reverse Prometheus-to-selected-exporter reachability after choosing its endpoint. No subnet-route advertisement should be needed.
- [ ] Build a separate read-only SDN collector using the existing NSOT and a distinct SDN job/metric scope.
- [ ] Check its exposition, freshness, field validity and inventory coverage before adding a scrape job.
- [ ] Add only new SDN scrape targets/views, preserving existing production jobs and dashboards.
- [ ] Verify target health, recent samples, query windows and expected no-forwarding baseline; capture actual desktop evidence.
- [ ] Discuss and approve any later host/SNMP/syslog additions before changing devices.
- [ ] Separately build the AI evidence consumer after we agree its behavior.

Jenkins and the B4 DevOps validation pipeline remain deferred pending the TA discussion. This monitoring design does not implement that gate or enable autonomous network actions.

## Evidence and source notes

Private inspection results are in `setup-evidence/boulder-*.json` and `setup-evidence/monitoring-*.json`; source excerpts were redacted before being returned. Boulder access material stays in `.private/boulder-access.json` (600), separate from the physical-lab credentials. Raw shared-document and remote-source caches are private/ignored.

Only the named Boulder/monitoring services and authorized physical SDN machines were accessed. Other devices seen in existing Prometheus target lists were not contacted. No SSH login to a monitoring VM was needed for the public read-only service health/metrics checks. No Grafana administrative or write operation was attempted.
