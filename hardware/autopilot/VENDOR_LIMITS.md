# Vendor switch limitations and fallbacks

Responses are demonstrated on both Open vSwitch nodes (`ovs1`, `ovs2`) and a
vendor switch (`hp1`, HP ProCurve; the Arista EOS switches are the other vendor
devices). Where a vendor switch cannot support an action, the loop falls back and
records the limit.

## Per-switch capability

| Action | OVS (ovs1/ovs2) | HP ProCurve (hp1) | Arista EOS (arista1/2) |
|---|---|---|---|
| Install drop flow (`actions:[]`) | yes (table 0) | yes (**table 100**, vendor pipeline 0→100) | yes (table 0) |
| Strict-delete a flow | yes | yes | yes |
| Per-flow **meter / rate-limit** | yes (OVS meters) | **no** (not available in this lab's OF1.3 ProCurve pipeline) | not used |
| Port admin up/down (link remedy) | no OF-flow remedy | no OF-flow remedy | no OF-flow remedy |

## Fallbacks

1. **Traffic flood on HP (no meters).** The natural flood response is a meter /
   rate-limit. The HP ProCurve does not expose per-flow meters here, so the loop
   **falls back to an ingress drop rule** for the offending source instead of
   policing. `respond.build_candidate` sets `vendor_limit` on the proposal so the
   operator sees why. On OVS a meter could be used; the drop fallback is applied
   uniformly for consistency and auditability.

2. **HP table id.** HP rules must go in **table 100** (the NSOT `procurve`
   driver), not table 0. `respond._table_for` selects the table per driver, and
   b4-gate's static check enforces it.

3. **Link failure (all vendors).** A down link / admin-down port / absent
   datapath cannot be remedied by an OpenFlow *flow* (it needs a port-mod or a
   physical fix). Detection is required and implemented; the automated response
   is an **advisory alert** (`kind: advisory`). A reroute onto the standby link
   is out of the flow-API scope and is left as an operator action. (This is why
   link_failure proposals show status `skipped` with an alert note rather than a
   flow plan — detection still counts; flow response does not apply.)

## Where each action is demonstrated
- **unauthorized_flow removal:** demonstrated on `ovs1` (synthetic rogue cookie)
  and `arista2` (the rogue DNS-drop fixture) — covers OVS **and** a vendor switch.
- **scan/flood drop:** demonstrated on `ovs1`; the same code path targets the HP
  (table 100) and Aristas, with the HP meter→drop fallback above.
- Every real write is gated by b4-gate + read-back; see README.
