# SDN Autopilot — closed-loop threat detection & response

A read-first, safety-gated closed loop for the physical SDN lab: it watches the
live network, classifies threats, and responds — in **human-in-the-loop** or
**autonomous** mode, controlled from a web page and the CLI.

It is **additive**: it reuses the existing B1 analyst (telemetry), the B2
`policy_check` + b4-gate + Ryu write path, and the monitoring collector. It does
not modify any of them.

## Loop

```
collector snapshot ─▶ detect ─▶ classify ─▶ propose ─┬─ HITL: await approval (web/CLI)
(read-only, ~9s)     (4 threats)                     └─ AUTO: respond now
                                                         │
                                 safety pre-filter ─▶ b4-gate validate ─▶ Ryu write ─▶ read-back
```

## Threats detected (from the collector snapshot + NSOT, read-only)

| Threat | Signal | Response |
|---|---|---|
| `link_failure` **(required)** | port `config&1`/`state&1`, or DPID absent from connected | advisory alert (no flow remedy — see VENDOR_LIMITS) |
| `unauthorized_flow` | flow cookie with no known owner, or a drop on protected traffic | strict-delete the rogue rule |
| `traffic_flood` | per-port pps/bps delta over threshold | drop the source at ingress (meter fallback — see VENDOR_LIMITS) |
| `port_scan` | one source → many distinct L4 dst ports | drop the source at ingress |

## Safety (defence in depth, all reused)

1. **Autopilot pre-filter** (`respond.safety_check`): switch known+connected, cookie in the AI namespace `0x4149`, **never match the management subnet 10.200.0.0/24**.
2. **b4-gate** validation in a Mininet copy (statically rejects protected/management touches, functionally ping-tests) — required PASS before any write.
3. **Read-back** verification + "all switches still connected" after every write.
4. **allow_hardware defaults OFF** — until set, responses are dry-run plans or gate-only. First-ever real write should be validated manually.
5. **Rate cap** (`max_per_hour`), **per-threat cooldown**, and a **kill switch** (`STOP` file / web button).

## Control

**Web section** (operator): `python3 -m sdn_autopilot.webui --bind 10.9.8.126 --port 8900`
— HITL/auto toggle, enable, allow-hardware, kill, demo-inject, live proposal feed, Approve/Reject.
Also folded into the main UI nav (served by sdn-ui at `/autopilot`).

**CLI** (`PYTHONPATH=/opt/sdn/b2-intent:/opt/sdn/autopilot python3 -m sdn_autopilot.run ...`):
`status | mode hitl|auto | hardware on|off | enable | disable | kill on|off | once [--demo] | run [--duration S --interval N --demo --force] | list | approve <id> | reject <id>`

Both surfaces read/write the same SQLite store (`/var/lib/sdn/autopilot`), so they stay consistent; only the loop process ever calls the real write path, under the single change-lock.

## Files
`detect.py` detectors · `store.py` state+queue · `respond.py` threat→flow+gate+enact ·
`loop.py` the loop · `run.py` CLI · `webui.py` web section · `tests/` unit tests ·
`VENDOR_LIMITS.md` · `FALSE_POSITIVES.md`.
