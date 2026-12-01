# Gateway, forwarding and failover

**Current state, November 30, 2026 (gateway app 0.2.0, `/opt/sdn/controller/gateway`).** This section supersedes
everything below. The older sections are kept as history: paths under `/home/sdn/dj`, the single OVS1 → OVS2 → Arista2
path, "HP alternate route not implemented" and the 192.168.100.100 host are all out of date.

- **All five switches forward.** Each learned host gets a path to the router: a BFS over the NSOT links that are up on
  both ends. The standby link Arista1 Ethernet19 ↔ HP1 port 1 is used only when no path exists without it.
- **Per hop:** ICMP to and from the gateway (priority 200, idle 120 s), plus a default route for all of the host's IPv4
  (priority 45, no timeout; cookie flag `0x80000000`), which is how hosts reach the Internet. DHCP (50), gateway punts
  (80), DNS (140), block page (180) and B2 rules (250/300) all win over it.
- **Failover:** a port-status change, the 15 s port refresh, or a switch connecting or disconnecting recomputes every
  path and replaces only the rules that changed. A host with no path loses its rules (fail closed) and gets them back
  when a path returns.
- **HP1:** table 100 matches only IP fields (MAC, ARP and in_port-only matches are rejected), so host rules there
  match `in_port` + IPv4 addresses. ARP reaches the controller through a catch-all goto to table 200.
- **Restart:** learned hosts are saved in `/var/lib/sdn/gateway/hosts.json` and their paths reinstalled as soon as
  the switches report their ports, with no need for each host to ARP again.
- **Hosts:** host1 192.168.100.103 (OVS1 port 4), host2 192.168.100.104 (OVS2 port 1).
- **Test (2026-11-30):** both VMs pinged 8.8.8.8 and the gateway at 5/s for 70 s while the designated Arista1–HP1 link
  was shut, then while the primary OVS1–OVS2 link was down, so traffic used Arista1–HP1. Result: 1,398 of 1,400
  replies. Evidence: `evidence/20261130T112500Z_failover/README.md`.
- **Also 2026-11-30:** the 12 old web rules for 192.168.100.100 (cookie `0x444A57420001`, a host that no longer exists)
  were recorded and removed: `evidence/20261130T113500Z_web_rules_removed/`. The B4 gate's copy of the app was synced.
- **Status:** `GET http://10.200.0.70:8080/dj/gateway/status` (`REST_API.md`).
- **Not covered:** a failure that leaves no path (e.g. OVS2–Arista2, the only link to the router) cuts the Internet
  until it returns. Physical cable pulls were not tested.

---

## History

### OVS1 gateway forwarding — November 16, 2026

OVS1 host-to-gateway ping is working. The user confirmed replies and left the ping running for capture. Twenty-three matching ICMP request/reply pairs were independently correlated across four physical capture points. Gateway ARP traversed the full OVS1 → OVS2 → Arista2 path and back, with unicast Ethernet destinations across the fabric.

## Running components

- Controller project: `/home/sdn/dj/sdn-gateway`; Ryu module `gateway_app.py`, pure decision code `sdn_gateway/core.py`.
- Service attachment: `/etc/systemd/system/ryu.service.d/zz-dj-gateway.conf`. The existing effective command and all applications were retained, including Walker DHCP, bootstrap, REST and our trace app.
- Private read-only status: `GET http://10.200.0.70:8080/dj/gateway/status`. No public write endpoint or UI change was added.
- Live host: `192.168.100.100`, MAC `5c:26:0a:24:8f:5a`, learned on OVS1 `eno4` / OpenFlow port 4. This is runtime observation, not a hard-coded host entry or a rewrite of shared NSOT.
- Gateway: `192.168.100.1`, actual router MAC `00:21:55:e7:58:00`; verified directly from Cisco Gi0/0.

## Packet lifetime and installed rules

Each active switch has three priority-80 controller punts: ARP, IPv4 ICMP to the gateway, and IPv4 ICMP from the gateway. ARP is parsed and handled separately from DHCP; non-ARP/non-ICMP packets are ignored by our handler. Valid hosts are learned only on verified OVS access ports, with live inventory/port checks. Transit packets cannot create or move a host attachment.

A host ARP request has its Ethernet destination changed to the real gateway MAC while retaining its sender identity. Packet-Out is issued on the **same switch** that received the Packet-In, to exactly one physical output port. The next switch repeats the process. The actual router ARP reply follows the reverse physical path. A later router-originated broadcast ARP for a known host is converted to unicast before entering the fabric. No FLOOD/ALL action is used. Endpoints may still emit broadcasts on their access links; broadcast propagation is suppressed across the fabric.

ARP uses the per-hop controller path. ICMP uses six priority-200 data rules for this host, matching ingress, protocol, both IPs and both Ethernet MACs:

| Switch | Host → gateway | Gateway → host |
| --- | --- | --- |
| OVS1 | 4 → 3 | 3 → 4 |
| OVS2 | 3 → 4 | 4 → 3 |
| Arista2 | 19 → 18 | 18 → 19 |

Rules have a 120-second idle timeout and no hard expiry; fallback punts allow relearning/reinstallation on demand. A first ICMP packet can also establish the host binding if the host already has a gateway ARP entry. Link-state changes clear only our dynamic rules. Host movement on eligible ports updates its return plan; conflicting bindings fail closed rather than flooding. This does not promise general DHCP lease-expiry reconciliation or arbitrary automatic topology-role discovery.

Our cookie namespace is `0x444A475700000000` with mask `0xffffffff00000000`; bootstrap cookies end in 1, 2 and 3, and each host gets a separate dynamic cookie. These rules are independent of the earlier one-hour `1.1.1.1` trace-test cookie. Existing DHCP/default rules were read back unchanged. This is user-directed network forwarding code; AI/MCP device execution remains disabled.

## Scope and compatibility limit

The active forwarding switches are **OVS1, OVS2 and Arista2**. All five OpenFlow datapaths remain connected. Arista1 and HP have no gateway rules in the final deployment. If the primary path breaks, this stage reports no available gateway route rather than choosing the unimplemented HP alternate.

The first deployment tried an ARP punt in HP's policy table 100. HP returned OpenFlow BAD_MATCH/BAD_FIELD (type 4, code 6). Its reported table features confirm the restricted policy pipeline. The attempt was rolled back. Initial REST cleanup defaulted to table 0, so the two accepted HP ICMP punts were then explicitly removed from table 100 and absence of the entire gateway namespace was verified before retrying. This cleanup never targeted teammate cookies. Full HP alternate-path support is **not complete** and needs its own pipeline design.

There were three short shared-controller restarts: first trial, rollback and successful primary-path deployment. No UI unit was restarted by this gateway work. Two early host ARP requests were dropped while initial switch/port observations were still arriving; these are retained in the status history. After readiness, the physical ping succeeded. Current-app flow errors were empty at acceptance.

The same core handles eligible host ports on OVS1 and OVS2; unit cases cover an added OVS2 USB data port and an OVS1 host move. **A physical OVS2 host/dongle test is pending.** Its interface and OpenFlow port must be discovered and deliberately added to the data bridge/inventory before use. Existing inter-switch and management ports must not be reclassified just because a host is requested. VLAN-tagged hosts and non-gateway/general Internet forwarding are outside this stage.

## Validation and evidence

- Twenty controller tests passed, including real Ryu packet-output behavior, excluded HP writes, full-path ARP, management exclusion, multiple OVS hosts, stale/down links and conflicts.
- Actual PCAPs: OVS1 eno3/eno4 each show 23 echo requests and 23 replies; OVS2 eno3/eno4 each show 24 and 24. Different capture start times explain the one-pair window difference. The common intersection contains 23 complete pairs across all four points.
- Each interface also captured two ARP frames. Zero relevant gateway broadcasts were observed on the fabric captures. A separate `tcpdump` decode agrees with the Python PCAP parser.
- All six installed ICMP data rules have nonzero request/reply counters. Vendor rule counters are snapshots with different reset/read timing and are not treated as equal end-to-end totals.
- Existing flow semantics and port configuration/state were preserved across all five switches. The explicit real-host packet profile matches the existing BFS trace path. The generic trace API's `packet_delivery_verified:false` is retained; physical delivery evidence belongs to this specific acceptance test, not every future trace.

[Submission screenshots and raw evidence](evidence/20261116T233839Z_ovs1_gateway/README.md). Controller deployment evidence is `/home/sdn/dj/sdn-gateway/evidence/20261116T233728Z`; the final local evidence folder is also mirrored under the controller project.
