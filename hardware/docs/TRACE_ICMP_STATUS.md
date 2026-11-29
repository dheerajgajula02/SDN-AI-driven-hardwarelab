# ICMP trace test — 2026-11-16

The user requested ICMP rules after the trace correctly reported an OVS1 table miss. Five destination-specific test rules are installed and verified, without replacing the existing DHCP/default rules or changing port state. The DJ UI's **Run ICMP example** opens:

[OVS1 → 1.1.1.1, modeled ingress 2](https://sdn-dj.dhcp.win/?src=ovs1&dst=1.1.1.1&in_port=2&trace=1)

At acceptance, the flow cross-check reports **“Flow rules agree with the calculated path”** for OVS1 → OVS2 → Arista2 → router. The source ingress is explicit; it is a modeled packet entering OVS1 data port 2, not a discovered physical test host. Unknown ingress is not silently assumed. Other packet choices or destinations may still drop or require more information.

## Installed scope

All rules match IPv4 (`eth_type=2048`), ICMP (`ip_proto=1`), destination `1.1.1.1`. Priority is 100, cookie is `0x444A49430001` (`75085847396353`), idle timeout is zero, and **hard timeout is 3,600 seconds**.

| Switch | Table | Output | Example source ingress |
| --- | --- | --- | --- |
| Arista1 | 0 | Ethernet18 / 18 | 19 |
| Arista2 | 0 | Ethernet18 / 18 | 19 |
| HP1 | 100 | 2 | 1 |
| OVS1 | 0 | eno3 / 3 | 2 |
| OVS2 | 0 | eno4 / 4 | 2 |

HP retains its table-0 → table-100 pipeline. Each output moves toward the router along the verified graph. The overlay is static and does not implement automatic failover.

Installation/readback completed at 22:49:32 UTC. Rules expire approximately **23:49:32 UTC / 4:49:32 PM MST, November 16, 2026**; individual switch timers start a few seconds before that recorded estimate. There is no renewal service. After expiry, a renewed drop report is expected unless another authorized forwarding application supplies matching rules.

No ARP forwarding, return-path forwarding, router configuration, management change or general learning/flooding was added. No packet was sent by the trace. `forwarding_verified:false` and `flow_validation.packet_delivery_verified:false` remain correct: flow agreement is not proof of successful ping or Internet delivery. The AI/MCP handlers remain simulators.

## Artifacts and cleanup

Controller manifest: `/home/sdn/dj/sdn-trace/icmp-tests/20261116T224929Z/manifest.json`. Its adjacent `verification.json`, before/after snapshots and trace JSONs preserve the checks. The earlier preflight timeout and the unknown-ingress trial/owned-cookie rollback are retained separately.

To remove the overlay early, run this **only when removal is intended**:

```bash
cd /home/sdn/dj/sdn-trace
/home/sdn/ryu/bin/python tools/icmp_trace_rules.py --remove /home/sdn/dj/sdn-trace/icmp-tests/20261116T224929Z/manifest.json
```

The script uses strict table/priority/match deletion with a full cookie mask. It does not clear switch flow tables. Reapplying is not automatic and refuses to overwrite an existing owned cookie.

[Postmortem](TRACE_UI_POSTMORTEM.md) · [Reviewed screenshots and checks](evidence/20261116T225322Z_icmp_ui_postmortem/README.md)
