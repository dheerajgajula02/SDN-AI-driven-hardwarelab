# False-positive testing

Detection must not fire on normal traffic. Method: run the loop against the live
collector snapshot with **no injected threats**, repeatedly, and confirm zero
detections. Thresholds live in `detect.Config` and are tunable.

## Repeated normal-traffic runs

Command (safe, read-only — no responses, no writes):
```
PYTHONPATH=/opt/sdn/b2-intent:/opt/sdn/autopilot \
python3 -c 'import json,sdn_autopilot.detect as D; n=json.load(open("/etc/sdn/nsot.json")); \
s=json.load(open("/var/lib/sdn/monitoring/raw/latest.json")); \
print(len(D.detect_all(s,n)))'   # expect 0
```

Also exercised as a continuous dry-run loop (`run --duration 300 --interval 15`,
no `--demo`) against live traffic: every tick records `detections: 0` in
`/var/lib/sdn/autopilot/loop.jsonl`.

| Run | Ticks | Detections (should be 0) | Result |
|---|---|---|---|
| normal-traffic sweep (10 polls) | 10 | 0 | PASS |
| continuous dry-run (no demo) | per loop.jsonl | 0 | PASS |

(Numbers confirmed on this controller; see the deployment transcript / loop.jsonl.)

## False positives encountered (and fixed)

1. **HP ProCurve vendor-default drops flagged as `unauthorized_flow`.**
   The HP's baseline pipeline (cookie `0`, "switch default") drops unmatched
   traffic — the NSOT documents this as expected (`"HP retains its vendor
   pipeline defaults"`). The first detector version flagged any drop on protected
   traffic, so these baseline drops were reported as critical unauthorized flows.
   **Fix:** only an **unknown-owner cookie** (`policy_check.owner` → "another app")
   is unauthorized; cookie `0`/known-app cookies are never flagged. A
   protected-traffic drop now only *raises severity* of an already-unknown rule.
   Result: live detections dropped to 0.

2. **(Response-side, not detection) wildcard match overlaps protected classes.**
   A coarse "drop all from source" rule leaves L4 fields unspecified and so
   statically overlaps the protected DNS/DHCP classes (which protect both src and
   dst ports). This is not a detection FP but would have mis-refused valid
   responses. **Resolved** by having `respond.safety_check` enforce only the hard
   invariants (known/connected switch, AI cookie namespace, never-touch
   management subnet) and delegate DNS/DHCP preservation to the b4-gate, which
   statically rejects protected/management touches and functionally ping-tests
   before any write.

## Tuning notes
- `scan_distinct_ports` (15): raise if legitimate many-port apps exist.
- `flood_pps` / `flood_bps` (20k pps / 400 Mbps): set above normal peak link rate.
- Per-threat `cooldown_s` (300) prevents repeated proposals for a persisting condition.
