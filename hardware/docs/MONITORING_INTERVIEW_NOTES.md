# Monitoring decisions for the interview

The implementation is described in [MONITORING_STATUS.md](MONITORING_STATUS.md). These are the monitoring choices and their reasons; they do not define the future AI response policy.

## A short explanation to give

“We use the physical NSOT for device identity and topology, and collect observed state through read-only interfaces. Ryu supplies OpenFlow statistics; node exporter supplies Linux host metrics; SNMP supplies supported appliance health; the old management switch uses SSH because its SNMP agent crashed during broad polling. A collector on the controller preserves original responses and exports SDN-labelled metrics to our existing Prometheus. Grafana has a separate SDN dashboard and organization behind the existing SDN login. We validate the values at matching timestamps and keep the exact raw records, including errors and unusual counters.”

## Choices and tradeoffs

| Choice | Why we made it | Practical limit or tradeoff |
|---|---|---|
| Run one collector on the physical controller under `/home/sdn/dj/sdn-monitoring` | It already has Ryu, the physical inventory and management access. Remote monitoring needs one private endpoint instead of routes into every switch. | Collection depends on the controller and its management connectivity. |
| Reuse Boulder’s existing Prometheus/Grafana stack | Reuses working monitoring infrastructure and the previous lab’s monitoring patterns. | We preserve the traditional lab’s jobs and dashboards and work within the VM’s capacity. |
| Read device identity/DPIDs/interfaces/links from the physical NSOT | Avoids copying the virtual topology into the hardware lab or hard-coding a second inventory. | NSOT expresses inventory/intended topology; telemetry expresses observed state. Restart the collector after an inventory change. |
| Ryu/OpenFlow statistics for the five forwarding devices | Gives datapath connections, data ports, counters, flows, tables, group/meter responses and recent port events through the existing OpenFlow 1.3 control path. | A counter or an Up link does not prove packet delivery. Source event history is bounded by Ryu’s event buffer. |
| Node exporter on OVS1, OVS2 and the controller | Linux CPU, RAM, filesystem, NIC, process/service and other supported host metrics are available through standard exporters. | “Linux hosts” means these three machines. The unplugged external test host is not included or invented. |
| Read-only SNMP on Arista1, Arista2, HP1 and the router | Provides supported platform CPU, memory/storage, interface and environmental observations beyond OpenFlow. | Sensor availability, meaning and averaging windows depend on the vendor/MIB. We retain unsupported/error responses explicitly. |
| SSH fallback on management switch .69 | Broad SNMP walks correlated with repeated address-error reboots in its old IOS. Removing our new SNMP community and using fixed read-only `show` commands restored stable collection. | Exact offending OID/firmware defect has not been isolated. There is an explicit guard against SNMP polling .69. No further crash reproduction is needed. |
| Two CPU panels | Linux CPU is derived from CPU-time counters; appliance CPU uses the platform’s reported readings. Separating them makes their different methods clear. | **All eight devices have CPU coverage:** three Linux machines plus five appliances. These are not identical instantaneous measurement methods. |
| Collect another cycle 15 seconds after completion; SNMP/SSH every fourth cycle | Keeps port/flow/host observations relatively frequent while reducing load on older appliances. | This is polling, so detection latency and capture windows are finite. Slow cycles extend the interval. |
| Scrape only the SDN Prometheus job every 30 seconds | About 54,000 SDN series must fit the existing 6 GB Prometheus VM. This provides storage headroom while retaining its existing seven-day retention and legacy job intervals. | Prometheus history has 30-second sampling. The original collector-cycle responses remain in the raw archive. |
| Compute traffic rates and Linux CPU over a two-minute window | Rates use changes in cumulative counters. CPU uses the ratio of idle time to total reported CPU time, excluding guest double-counting. | These are derived averages. A live one-second CLI reading can differ because its time window is different. |
| Preserve raw responses in private daily gzip JSONL plus an atomic latest snapshot | Keeps source identity, observation times, complete collected values and failures available for audit and later AI work. | Raw archives have no automatic deletion; monitor their disk usage. Authentication material is redacted from SSH transcripts. |
| Keep unusual values exactly as reported | Avoids silently “fixing” the source data or treating an odd counter as proof of an attack. | Device firmware can report unusual or unsupported values. Raw integer precision is preserved; Prometheus float storage can round very large integers. |
| Separate `sdn_hardware` job, `sdn_` metric prefix and `project="sdn-hardware"` label | Makes SDN observations explicit and keeps dashboard queries separate from traditional-lab data. | Sharing a Prometheus server still requires backend query restrictions for public access. |
| Separate Grafana organization/folder/dashboard plus a private Viewer service account | Prevents the public SDN view from browsing the old lab’s organization and dashboards. | Grafana sees the backend Viewer account. This is shared-session proxy access, with one shared lab login. |
| Use the existing SDN session at `/monitoring/` | Users log in once across the four SDN sites and Grafana. The server validates the cookie before proxying Grafana. | The public proxy allows the SDN dashboard and approved SDN-scoped queries. Administrative APIs and arbitrary datasource proxying are blocked. |
| Keep Prometheus and raw collection endpoints private over NetBird | Public access is limited to authenticated Grafana presentation. The exporter also requires a bearer token. | Overlay availability is part of the monitoring path. |
| Preserve forwarding rules and management-interface configuration | Monitoring observes the lab; it does not install forwarding policy or disable links. | The initial SNMP agent crashes did interrupt management availability; the incident and workaround are documented rather than hidden. |
| Keep collection failures and unknown states visible | Missing reads are not presented as healthy zero traffic. Link/connection state can be Unknown; failed optional host collectors remain visible. | An unsupported measurement is a coverage limitation, not automatically a network fault. |

## How we verify that displayed values match device reports

The value audit fixes one evaluation time, reads the corresponding Prometheus values, and finds the exact original collection record in the raw journal. It independently compares original Linux-exporter, SNMP and OpenFlow numeric values. It also reconciles the complete exporter output for that same record with storage. Grafana’s ordinary panel queries are compared with direct Prometheus results at the same time.

This avoids comparing an old dashboard counter with a newer device read and incorrectly calling the normal counter increase an error. The large collapsed raw SNMP table is checked value-by-value at storage rather than downloading tens of thousands of Grafana frames. Final counts and any differences are recorded in the value-audit report.

Prometheus normalizes some label formatting: empty labels equal absent labels, and histogram/summary boundary labels are canonicalized. The audit accounts for those documented semantics. See the [Prometheus data model](https://prometheus.io/docs/concepts/data_model/) and [Prometheus 3 migration guide](https://prometheus.io/docs/prometheus/latest/migration/).

Large integers need an explicit qualification: Prometheus stores floating-point samples, so some integers above its exact-integer range are rounded. The raw archive retains the original digits. Grafana also formats units and decimal places for display. The verification report separates those expected representation effects from actual value mismatches.

## What is ready, and what remains separate

Monitoring, raw preservation, the private collection path, the authenticated dashboard and data-isolation checks are implemented. Local/controller tests, live backend checks, shared-login/logout checks and real desktop captures are saved with the evidence.

Forwarding remains intentionally closed: Arista/OVS flow tables are empty and HP retains its default pipeline. The OVS1 external-host port is down because no physical test host is connected. Those are the expected baseline observations.

The AI intent/decision loop, mitigation policies, notification destinations and TA-dependent Jenkins/DevOps validation pipeline require separate work and discussion. Monitoring supplies observations; it does not itself make or enforce those decisions.

## Final value-audit result

The comparison fixed evaluation time **1794724057 UTC epoch seconds** and matched Prometheus to the exact archived device collection **sequence 92** (finished at `1794724022.7716527`). It then compared Grafana's real datasource responses with direct Prometheus queries evaluated at that same time.

- **52,359 original numeric observations** were independently checked: Linux exporter values, SNMP numeric OIDs, OpenFlow port/flow counters and table statistics.
- **54,080 complete exported samples**, including derived/health values, matched a replay of that exact source collection into Prometheus's numeric representation.
- **32 ordinary Grafana queries** matched direct Prometheus results. The large collapsed raw SNMP table was checked numerically at storage rather than downloading tens of thousands of Grafana frames.
- **No unexpected value mismatches** remained. Empty-label equivalence and Prometheus 3 numeric boundary-label normalization were handled according to documented semantics.
- **18 large-integer precision differences** were observed: Prometheus stores floating-point values. The original digits remain unchanged in the private raw journal. This audit therefore proves pipeline consistency with that explicit representation limit; it does not claim bit-for-bit exact integers in Prometheus/Grafana.

The original result JSON is private in `raw/value-audit.json`. Read-only audit script: `tools/monitoring_value_audit.py`, also deployed on the controller. No device polling or configuration changes were performed for this comparison; it uses the original collected source records and read-only Prometheus/Grafana queries.

