# Controller REST API (Part A, objective 6)

All applications run in one Ryu process on the controller (10.200.0.70, unit `ryu`) and share its REST server on
**http://10.200.0.70:8080**. It listens on the management network only and is never proxied publicly (the UI at
sdn.dhcp.win reads it server-side). Real responses from 2026-11-30 are saved in
`evidence/20261130T115000Z_rest_api/<name>.json` (the request path, HTTP status and full response).

| App | Code | Endpoints | Owner |
|---|---|---|---|
| NSOT / bootstrap | `controller/bootstrap` | `GET /nsot`, `/nsot/status`, `/nsot/plan` | Dheeraj |
| DHCP | `controller/dhcp` | `GET /walker/dhcp/status` | Walker |
| DNS filter | `controller/dns` | `GET /dj/dns/status`, `/dj/dns/reason?domain=` | Dheeraj (verdict service from `/etc/sdn/dns.source`) |
| Trace | `controller/trace` | `GET /lab9/trace?src=&dst=`, `/lab9/trace/status`, `/lab9/trace/topology` | Dheeraj |
| Gateway / forwarding / failover | `controller/gateway` | `GET /dj/gateway/status` | Dheeraj |
| OpenFlow statistics and rule writes | `ryu.app.ofctl_rest` | `GET /stats/switches`, `/stats/flow/<dpid>`, `/stats/portdesc/<dpid>`, `/stats/port/<dpid>`; `POST /stats/flowentry/add`, `/stats/flowentry/delete_strict` | Ryu |

Every endpoint the apps add is read-only (GET). Rules are changed only by the apps themselves, by the B2 change
runner after its pipeline passes and the user presses Apply, and by tools run deliberately by an operator.

## NSOT application
`GET /nsot`: the source of truth the controller loaded (`/etc/sdn/nsot.json`): switches (management IP, driver,
DPID, data interfaces and their OpenFlow port numbers), links (one marked `standby`), router, hosts, protected flows
and **default flows** (what each app installs by default, with tables, priorities and cookies).

`GET /nsot/status`: for each switch, whether it holds an OpenFlow 1.3 session to this controller, from where, and
whether the ports it reports match the NSOT:
```json
{"ok": true, "connected_count": 5, "expected_count": 5,
 "switches": {"ovs1": {"dpid": "000000000000001f", "dpid_decimal": 31, "mgmt_ip": "10.200.0.63", "driver": "ovs",
   "connected": true, "negotiated_version": "1.3", "n_tables": 254, "peer": "10.200.0.63:38518",
   "observed_ports": {"eno4": 4, "eno2": 2, "dj-block": 100, "eno3": 3},
   "data_ports_match": true, "extra_ports": {"dj-block": 100}, "management_excluded": true}, "...": {}}}
```
`extra_ports` lists ports the NSOT does not record. OVS1's `dj-block` (port 100) is the DNS block-page endpoint, so it
is listed but is not a mismatch.

`GET /nsot/plan`: the configuration the NSOT application applies to each switch. It comes from the same code as
`python3 tools/bootstrap.py --apply`, which is the operator command that applies it:
```json
{"controller": "tcp:10.200.0.70:6653", "openflow_version": "1.3",
 "switches": {"arista1": {"mgmt_ip": "10.200.0.64", "driver": "eos", "commands": ["enable", "terminal length 0",
   "configure terminal", "openflow", "shutdown", "bind mode interface", "bind interface Ethernet18,Ethernet19",
   "controller tcp:10.200.0.70:6653", "exit", "no shutdown", "end", "show openflow", "show openflow ports"]}, "...": {}}}
```
Applying is deliberately not a REST call. It briefly interrupts the data plane and needs the switch logins, which the
Ryu process does not hold. `tools/bootstrap.py --verify` performs the same check as `/nsot/status` from the
operator's machine.

## DHCP (Walker's app)
`GET /walker/dhcp/status`: the router port, edge ports, clients and their leases, counters and the last packets. Each
DHCP packet is punted at every hop and forwarded as unicast toward the router (192.168.100.1, which is the DHCP
server) and back:
```json
{"router": {"switch": "arista2", "port": 18, "ip": "192.168.100.1"},
 "edge_ports": [{"switch": "ovs1", "port": 4, "up": true}, {"switch": "ovs2", "port": 1, "up": true}],
 "clients": {"bc:24:11:25:ce:c1": {"switch": "ovs2", "port": 1, "ip": "192.168.100.104",
   "lease": {"dhcp_server": "192.168.100.1", "gateway": ["192.168.100.1"], "dns_servers": ["8.8.8.8"]}}},
 "stats": {"requests": 2, "replies": 2, "dropped_rogue_server": 0, "dropped_unknown_client": 0}}
```
Renewal test (host2, `networkctl renew eth1`): `evidence/20261130T114500Z_dhcp_renewal/`. REQUEST in at OVS2 edge port
1 → OVS2 port 4 → Arista2 19 → 18 (router), ACK back the same way; host2 kept 192.168.100.104.

## DNS filter
`GET /dj/dns/status`: the policy, counters, recent decisions, latest blocked domains, block page and forwarding
switches. Every UDP/53 query is checked against the verdict service. Good answers are forwarded unchanged; a bad
domain gets an A record for the block page 192.168.100.2 (TTL 10), served on OVS1 `dj-block`. TCP/53 is sent to
the controller and never forwarded, so DNS over TCP cannot bypass the check.
```json
{"policy": {"bad": "HTTP demo DNS sinkhole", "api_unavailable": "allow and log", "dns_transport": "IPv4 UDP/53"},
 "counts": {"allowed": 761, "blocked": 13, "unavailable_allowed": 0, "malformed": 0},
 "block_page": {"ip": "192.168.100.2", "switch": "ovs1", "interface": "dj-block", "port": 100},
 "forwarding_switches": ["arista1", "arista2", "hp1", "ovs1", "ovs2"], "block_page_up": true}
```
`GET /dj/dns/reason?domain=neverssl.com` → `{"domain": "neverssl.com", "blocked": true, "reason": "local blocklist"}`.
Live check 2026-11-30: from both VMs `dig @8.8.8.8 neverssl.com` returned `192.168.100.2`, and fetching
`http://192.168.100.2/` returned the "Site blocked" page. `example.com` from host1 was logged as allowed.

## Trace
`GET /lab9/trace?src=<switch|host|IP>&dst=<switch|host|IP>`: a BFS over the links that are currently up, ingress and
egress port per hop, the router's route lookup for addresses beyond the LAN, and (`flow_validation`) a check of
the calculated path against the rules installed on each switch. Example `src=192.168.100.104&dst=8.8.8.8`:
```json
{"status": "boundary_reached", "nodes": ["ovs2", "arista2", "internet_router"],
 "hops": [{"name": "ovs2", "in_interface": "enp5s0f0", "in_port": 1, "out_interface": "eno4", "out_port": 4},
          {"name": "arista2", "in_interface": "Ethernet19", "in_port": 19, "out_interface": "Ethernet18", "out_port": 18},
          {"kind": "router", "name": "internet_router", "in_interface": "GigabitEthernet0/0",
           "out_interface": "GigabitEthernet0/1", "route": {"prefix": "0.0.0.0/0", "next_hop": "198.11.21.1"}}]}
```
`src=host1&dst=192.168.100.1` returns `path_found` over ovs1 4→3, ovs2 3→4, arista2 19→18, and the rule check says
`rules_agree: true` (each hop has an installed rule that sends the packet to the calculated port). `host1 → host2`
reports `rules_agree: false`, which is correct: hosts have no host-to-host forwarding unless a B2 change allows it.
The path is a calculation plus a rule check; it does not prove packet delivery (pings do).

Fixed 2026-11-30: host IPs recorded without a prefix (`192.168.100.103`) were treated as /32 networks
(`gateway_not_defined`). A source given as an IP is now also checked with its real source address.

`GET /lab9/trace/status` (app version, router, recent port events) and `GET /lab9/trace/topology` (every link with
its up/down state on both ends).

## Gateway, forwarding and failover
`GET /dj/gateway/status`: learned hosts, each host's current path, the installed rules per host, reroute history and
rule errors:
```json
{"version": "0.2.0",
 "paths": {"192.168.100.103": {"switches": ["ovs1", "ovs2", "arista2"], "uses_standby_link": false,
            "hops": [{"switch": "ovs1", "in_port": 4, "out_port": 3}, {"switch": "ovs2", "in_port": 3, "out_port": 4},
                     {"switch": "arista2", "in_port": 19, "out_port": 18}]}},
 "internet_default_route": {"priority": 45, "cookie_flag": "0x80000000"},
 "failover": "Primary links first; the NSOT standby link (Arista1-HP1) is used only when no primary path is live. ...",
 "reroutes": [{"reason": "port 1 on ovs2 went down", "changes": [{"host": "192.168.100.104", "path": null}]}],
 "hosts_restored_at_start": ["192.168.100.103", "192.168.100.104"], "flow_errors": []}
```
Failover test: `evidence/20261130T112500Z_failover/README.md`.

## Examples
```sh
curl -s http://10.200.0.70:8080/nsot/status | python3 -m json.tool
curl -s 'http://10.200.0.70:8080/lab9/trace?src=host1&dst=8.8.8.8'
curl -s http://10.200.0.70:8080/dj/gateway/status
curl -s http://10.200.0.70:8080/walker/dhcp/status
curl -s 'http://10.200.0.70:8080/dj/dns/reason?domain=neverssl.com'
```
