# B2 intent runner

Turns one plain-English request into a network change that goes through the DevOps pipeline first.

```bash
cd /opt/sdn/b2-intent
python3 -m tools.intent_change "Block host1 from pinging host2."
python3 -m tools.intent_change "Allow ping from host1 to host2."      # undo; also runs the pipeline
python3 -m tools.intent_change --no-prod "..."                       # stop after the pipeline
```

1. **AI**: the configured model (`/etc/sdn/sdn.env` primary, then fallbacks) picks one MCP tool,
   `propose_flow_add` (block ICMP between NSOT hosts or to the gateway) or `propose_flow_remove`
   (a rule this runner installed), or answers in words. Then nothing changes.
2. **MCP**: the local stdio server `sdn_analyst.flow_mcp` compiles the call into Ryu flow JSON from
   `/etc/sdn/nsot.json` (cookie namespace `0x4149…`, priority 300).
3. **DevOps pipeline**: `POST http://10.9.8.182:8787/api/v1/validate` (Jenkins `sdn-hardware/flow-validation`).
   The rules this runner already installed go in `existing`, so the change is tested on top of them.
   The only ping tests: every NSOT host reaches the gateway.
4. **Hardware**: only when the pipeline passed, and its report carries the hash of exactly this change and
   this NSOT, the rule is added (`/stats/flowentry/add`) or removed (`/stats/flowentry/delete_strict`) on the
   controller's Ryu REST, then read back.

The result is printed as JSON. Everything is recorded in `/var/lib/sdn/b2/`:
`history.jsonl` (shown on the UI's **Change history** page), `active-flows.json` (rules on the switches now),
and `runs/<id>/` (model request/response, MCP transcript, candidate, pipeline reply).

Not built yet: human approval (HITL) before step 4, and actions other than ICMP block/remove.
Tests: `python3 -m unittest tests.test_intent_change tests.test_flow_mcp`.
