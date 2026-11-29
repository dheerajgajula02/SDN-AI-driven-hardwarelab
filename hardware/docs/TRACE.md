# Hardware SDN path calculator

The application runs on the controller from `/home/sdn/dj/sdn-trace` and is loaded alongside the existing bootstrap and `ryu.app.ofctl_rest`. It accepts a source/destination, collects current OpenFlow port descriptions and Cisco routes, builds the physical data graph, and returns a BFS path with switch DPIDs, interfaces and OpenFlow port numbers. At the router it performs longest-prefix lookup and recursive next-hop resolution.

This version calculates available topology paths. Responses explicitly say `mode: topology_prediction` and `forwarding_verified: false`. It does not install flows, change interfaces, send data probes, prove packet delivery, or implement a forwarding/failover application. A path can exist while forwarding remains closed.

Each trace now also includes `flow_validation`: a read-only comparison of installed OpenFlow rules against that same BFS path. This does not calculate a second route. Empty tables and the HP default pipeline currently report a drop even when BFS finds a physical path.

## Flow-rule comparison

The collector reads each switch's live `/stats/flow/<dpid>` response. The evaluator starts at table 0, selects the highest-priority matching rule, follows forward `GOTO_TABLE` instructions, and models supported apply/deferred actions, metadata, VLAN changes and header rewrites. At each switch it compares the resulting output port with the existing BFS hop. A mismatch stops the verified prefix; later rows are conditional local assessments, never evidence that a packet reached them. A switch requested as the destination needs no onward output. Router rows retain the existing route lookup and do not claim ACL, ARP, NAT or upstream verification.

Results are `matches`, `drop`, `different_output`, `unverified`, or `no_calculated_path`, with matched table, priority, cookie, match, actions and the first issue. A table miss is a drop. Missing/stale reads are unverified, rather than empty tables. Missing packet fields, ambiguous rules, controller outputs, groups, meters and unsupported actions also return unverified. No packets or temporary flows are used to validate this model. Flow collection is not atomic; concurrent changes can invalidate the result.

The declared packet profile is IPv4 ICMP. Destination IP and a routed destination's gateway MAC come from the request/NSOT; recorded host information supplies ingress and source fields. Unknown MAC, ingress and VLAN fields stay unknown. Optional `packet` JSON supplies details for rule matching, for example:

```sh
/home/sdn/ryu/bin/python -m hardware_trace --src ovs1 --dst 1.1.1.1 --packet '{"in_port":4,"vlan_vid":"untagged","ipv4_src":"192.168.100.10"}'
```

These are example packet fields, not host configuration or traffic generation. The source ingress must be a known data port, and fields cannot contradict a known host attachment or requested destination IP. Public UI packet details use the same read-only model. Both `forwarding_verified` and `flow_validation.packet_delivery_verified` remain false even when rules agree; real delivery requires a connected host and traffic tests.

Pipeline behavior follows the [ONF OpenFlow 1.3 specification](https://opennetworking.org/wp-content/uploads/2014/10/openflow-spec-v1.3.0.pdf), interpreted from the controller's actual Ryu flow-statistics format. Unit fixtures exercise supported positive paths, drops, mismatches and safe unknowns; they do not assert live forwarding is installed.

## Use on the controller

```sh
cd /home/sdn/dj/sdn-trace
/home/sdn/ryu/bin/python -m hardware_trace --src ovs1 --dst arista2
/home/sdn/ryu/bin/python -m hardware_trace --src ovs1 --dst router
/home/sdn/ryu/bin/python -m hardware_trace --src ovs1 --dst 1.1.1.1
```

The external IP is only a routing-table lookup argument; no connection or probe is sent to it.

Ryu REST on `.70:8080`:

```text
GET /lab9/trace?src=ovs1&dst=arista2
GET /lab9/trace?src=ovs1&dst=1.1.1.1
GET /lab9/trace/status
GET /lab9/trace/topology
```

Only GET routes exist. POST/PUT cannot configure anything through this application. The existing `ofctl_rest` API remains a separate application with its own capabilities.

## Path and router rules

- NSOT defines physical cabling; fresh runtime observations define whether an edge is usable. If either endpoint is down, the edge is excluded. Missing/stale observations are unverified and excluded. Default freshness is 30 seconds.
- The graph excludes management interfaces. Each request reads all five switches; Cisco SSH collection runs outside the Ryu event loop. The app also records the latest 64 received port-status events for inspection. This is not a continuous health-probe or automatic forwarding service.
- BFS minimizes link count and returns a simple path. Equal-hop choices are deterministic. Standby links are permitted as candidate paths and clearly flagged; this does not activate standby forwarding.
- Switch names can be used while Host1 is absent. A real host source requires its IP/prefix, MAC, known data attachment and an Up port. Host1 currently returns `unresolved_host`.
- For this physical single-LAN design, an addressed host on the router LAN uses the gateway attachment at Arista2 Ethernet18 → Cisco Gi0/0. Other source subnets require an explicit inventory extension; no virtual VLAN/gateway mapping is assumed.
- The Cisco route lookup chooses the longest prefix and resolves next hops to an output interface. Ambiguous ECMP, policy routing, unsupported route formats, missing routes and recursive loops stop with an explicit reason. An unknown LAN destination is not sent to the default route.
- An external destination normally returns `boundary_reached`, `lab_path_complete: true`, `complete: false`, with WAN output, prefix and next hop. Upstream hops/delivery remain unverified. A destination equal to a local router address stops at the router.

## Files and verification

`hardware_trace/engine.py` is the pure path calculator, `routing.py` parses/selects routes, `collect.py` performs fixed read-only collection, and `trace_app.py` registers Ryu REST routes. Network collection is limited to the authorized `.60`–`.70` machines; the REST target is fixed to `.70:8080`, redirects/proxies are disabled, and router SSH is fixed to `.60` with a pinned host key.

Credentials are separate in `machine-access.txt`, mode 600; do not commit or display them. Router SSH uses OpenSSH and `sshpass`, with legacy algorithms enabled only for the fixed Cisco connection. No Python packages are required for the pure unit tests. The controller's Paramiko 5 does not support the router's legacy key exchange and is left unchanged.

```sh
python3 -m unittest discover -s tests -v
```

Tests include an independent exhaustive path oracle across all 32 failure subsets and 20 ordered switch pairs (640 comparisons), router-prefix/default-gateway cases, explicit error handling, and the asymmetric shutdown observations. These fixture/fault simulations do not claim new physical failures or end-to-end delivery.

Deployment uses `python3 tools/deploy_trace.py`. It first tests the code and live collection on the controller, then installs a dedicated `trace.conf` systemd override and restarts Ryu. The original bootstrap/service configuration is preserved; the previous trace override is restored if startup health fails. Controller files, private access data and backups stay under `dj/sdn-trace`.
