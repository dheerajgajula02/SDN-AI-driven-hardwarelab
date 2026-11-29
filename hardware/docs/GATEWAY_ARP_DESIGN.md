# Gateway ARP and ICMP — discussion design, November 16, 2026

Historical design draft. Superseded by the user's subsequent request to work on OVS1 and the deployed primary-path stage in `GATEWAY_STATUS.md`. OVS1 physical ping now passes; OVS2 dongle/host validation and HP alternate-path support remain pending. The notes below preserve the discussion and should not be read as the latest deployment status.

## Latest user requirements

- ARP must traverse the actual data path hop by hop, using one selected output per hop. Do not inject a packet directly at Arista2 to bypass OVS1/OVS2.
- Rewrite the Ethernet destination to a known unicast address before transmitting into the fabric; do not use FLOOD/ALL or propagate broadcast frames.
- Use Walker's DHCP design as inspiration without editing his implementation.
- Support hosts on eligible data ports of both OVS1 and OVS2, rather than hard-coding OVS1 port 4. Management interfaces remain excluded.

## Read-only reference findings

Read controller `/home/sdn/walker/walker_dhcp_app.py` and `/home/sdn/walker/dhcp_core.py`. Walker installs DHCP-to-controller rules, learns a client's original edge attachment, rewrites request Ethernet destinations to the router's real MAC at ingress, and sends a Packet-Out on the selected port of the SAME switch that received the Packet-In. Each next switch repeats that decision, so the packet physically traverses every cable. Replies follow the learned client attachment. His BFS excludes down endpoints and tries non-standby links before using the standby path. The app ignores non-DHCP packets.

His port roles come from NSOT link/router attachments; non-link/non-router ports are classified as edge ports. That static-role assumption cannot identify a host replacing a cable on a port still recorded as an inter-switch link.

The current DHCP status reports a client at OVS1 port 4 with IP `192.168.100.100`. This is a DHCP observation, not proof of ping or an authorization to change that host. It reports OVS1 port 4 as the only current edge port. OVS2 data ports 2, 3 and 4 are all recorded as inter-switch links.

## Proposed processing

1. Read our NSOT for allowed data interfaces, link ports, DPIDs and gateway attachment/IP/MAC; validate against fresh port state and read-only gateway information. Learn host IP/MAC/location from its ARP on a verified host-facing data port. Keep observed bindings separate from intended NSOT inventory.
2. Install our own bounded ARP Packet-In rules. For a host request targeting the gateway, preserve the host's ARP sender IP/MAC and Ethernet source, rewrite only the Ethernet destination to the real gateway MAC, and send it from the ingress OVS switch onto the first physical path link.
3. At each subsequent switch, choose the next live output port and send the packet from that switch. A directed installed-flow design is also possible, but the exact proactive/reactive mix remains to be agreed. Do not describe per-hop controller Packet-Out handling as already-installed dataplane forwarding.
4. Deliver the request through Arista2 Ethernet18 to the actual router. Verify that it learns the host mapping and returns its actual ARP reply. Forward that unicast reply hop by hop to the learned host attachment. This is the proposed simpler replacement for the earlier local-proxy-plus-extra-router-request design; no far-edge shortcut is used.
5. Handle later gateway-originated ARP requests in the reverse direction: use a known host mapping to rewrite Ethernet destination to the host MAC, then forward through the actual path. Unknown/conflicting host identity or unavailable paths produce an explicit failure rather than flooding.
6. Install/read back scoped ICMP rules to/from gateway `192.168.100.1`, in both directions on the actual selected path. Existing DHCP/DNS rules and management stay intact. Learn/update host attachments without mislearning transit traffic; remove only our stale return rules if a host moves.

For a host on OVS1, the current normal path is OVS1 → OVS2 → Arista2 → router. A host on an eligible OVS2 access port starts at OVS2 → Arista2 → router. Other available paths depend on the verified topology and policy; no fixed source port 4 assumption belongs in the algorithm.

All OVS data ports may be eligible for host use when their current role permits it. A physical port cannot simultaneously carry its current inter-switch cable and a directly attached host. Replacing a link with a host requires updating or verifying its topology role before treating it as an edge; link-up status alone does not identify the peer. Automatic role discovery/reclassification is not yet implemented or approved as a specific mechanism. Never include management `eno1`, LOCAL or reserved OpenFlow ports.

Broadcasts emitted by an endpoint may still arrive on its access link. The proposal suppresses their propagation across the data fabric; it cannot promise that an unmodified endpoint never emits a broadcast frame.

## Deployment and validation still to agree

Our controller app/code would live under `/home/sdn/dj`, not Walker's folder. A new Ryu app normally needs a coordinated restart of the shared controller process. No restart or implementation is authorized merely by this discussion draft. Validate ARP cache learning on this Cisco router, actual host-to-gateway ping, per-hop captures/counters, multiple hosts/eligible OVS ports, stale/moved bindings and unchanged teammate rules before claiming acceptance.

Private inspection outputs: `setup-evidence/10.200.0.70-walker-dhcp-arp-design-reference.json`, `setup-evidence/10.200.0.70-walker-dhcp-engine-arp-reference.json`, and `setup-evidence/10.200.0.70-walker-edge-role-any-ovs-host-review.json`.
