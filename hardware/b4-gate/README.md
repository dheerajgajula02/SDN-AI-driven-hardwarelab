# SDN hardware B4 gate

Jenkins on Boulder: folder **`sdn-hardware`**, job **`flow-validation`** (built from `Jenkinsfile`).
The code is deployed at `/home/dheeraj/sdn-hardware` on Boulder, and the job copies a snapshot of it into each build.

## REST API (for teammates and the AI analyst)

`gate_api.py` runs on Boulder as the user service `sdn-gate-api` and listens on `0.0.0.0:8787`. Over NetBird it is
reachable at `http://10.9.8.182:8787`.

| Call | What it does |
|---|---|
| `POST /api/v1/validate` | Body is the candidate JSON. Runs the whole pipeline and returns the verdict (takes about 1 minute). |
| `POST /api/v1/validate?wait=false` | Queues the run and returns `202` with the build number straight away. |
| `GET /api/v1/builds/<n>` | Status and verdict of a build. |
| `GET /api/v1/health` | Checks that the Jenkins job is reachable. |

```bash
curl -X POST -H 'Content-Type: application/json' \
     --data-binary @examples/block-host1-icmp-to-gateway.json http://10.9.8.182:8787/api/v1/validate
```

The response includes:
- `passed` (true/false), `verdict`, `stopped_at`, `summary` and `failed_checks`
- every check, with its detail
- `links.build`, `links.console`, `links.report` and `links.tests`, all on `https://jenkins.dheerajgajula.com`

A pass and a fail both return HTTP 200, so read `passed`. `400`/`413` mean the input was bad, and `502` means
Jenkins could not be reached.

## What happens to a candidate flow

1. **Unit tests** (`tests/`) for the gate itself.
2. **Pull the live NSOT, then validate against it statically.** Every run fetches the NSOT from
   `http://10.9.8.126:8810/nsot.json`. That feed is the `sdn-nsot-feed` service on controller .70, NetBird only,
   source in `../nsot-feed/`. It serves `/etc/sdn/nsot.json`, the same file the production
   bootstrap, trace, gateway, DNS and DHCP apps load. If the feed is unreachable, the run fails rather than using a stale
   copy. The fetched file is what the VMs use, and its hash, source and modification time go into the report.
   (`tests/fixtures/nsot.json` exists only for the unit tests.) The candidate must use known DPIDs and NSOT
   data ports, and table 100 on the HP. Its cookies must be in the AI namespace `0x4149…`. It must not touch
   management `10.200.0.0/24` or drop DHCP/DNS/management TCP.
3. **Spin up the virtual topology** on the existing SDN virtual-lab VMs:
   - `sdn-controllers`: a separate Ryu 4.34 instance on `10.224.78.132:6653`, with its REST API on
     `127.0.0.1:8090`. It runs the production `bootstrap_controller.py`, `ryu.app.ofctl_rest` and `gateway_app.py`.
   - `mininet-ofm`: `vm/b4_topo.py` builds the NSOT in Mininet. All five switches keep their real DPIDs and
     OpenFlow port numbers. The router is `192.168.100.1` with its real MAC, and host1 is attached to OVS1 port 4.
     The HP keeps table 0 → 100.
4. **NSOT check**: the controller admits exactly the five NSOT DPIDs, with the NSOT port numbers.
5. **Baseline ping**: host1 → gateway must work.
6. **Install the candidate** through Ryu REST, then read it back from the switch.
7. **Ping tests after the change**: the candidate's own expectations, plus the protected default that host1
   reaches the gateway, plus a check that all datapaths are still connected.
8. **Report**: `run/report.json` gives PASS or FAIL. It is bound to the hashes of the candidate, the NSOT and the
   gate code. Flow dumps, the Ryu/Mininet logs and JUnit results are archived too. The lab is always torn down.

A PASS only allows the candidate to go to **B2 human approval**. The job never writes to physical devices.

## Candidate format

```json
{"name": "Block host1 ICMP to the gateway at OVS1 ingress",
 "flows": [{"dpid": 31, "table_id": 0, "priority": 300, "cookie": 4704084434270650369,
            "match": {"in_port": 4, "eth_type": 2048, "ip_proto": 1,
                      "ipv4_src": "192.168.100.100", "ipv4_dst": "192.168.100.1"},
            "actions": []}],
 "tests": [{"from": "host1", "to": "192.168.100.1", "expect": "unreachable"}]}
```

`flows` use the Ryu `ofctl_rest` `/stats/flowentry/add` format, with decimal DPIDs, so the same entries could
later be sent to the hardware controller. `actions: []` means drop.

Examples in `examples/`:

| Example | Expected result |
|---|---|
| `block-host1-icmp-to-gateway` | PASS: the block works and nothing else breaks |
| `bad-drop-all-ovs2` | FAIL at the ping tests after the change |
| `reject-management-port` | FAIL at static validation |

## Isolation

- **The reference team's lab on the same VMs is not touched.** That is Ryu on 6633/8080, `dns_verdict_service`,
  and the bridges `cisco1` … `ovs2`. Everything the gate creates is `b4`-prefixed or lives under `~/sdn-b4`, and
  cleanup removes only those. It never runs `mn -c`.
- **Advanced Netman is not touched.** The gate uses no Advanced Netman job, credential, Containerlab lab,
  `/opt/netman`, `/var/lib/netman` or lock.
- **VM logins** are folder-scoped Jenkins credentials (`sdnb4-mininet`, `sdnb4-controller`). SSH host keys are
  pinned in `known_hosts`.

## Limits

- The Arista and HP switches are emulated by OVS 2.0.2, using the physical DPIDs and port numbers and the HP
  table-0→100 pipeline. Vendor table restrictions and meters are not reproduced.
- The DHCP (Walker) and DNS (Sang) apps are not in the virtual copy. Hosts use their NSOT IP/MAC once recorded,
  and until then a static lab address (host1: `192.168.100.100/24`).

## Updating

Edit locally under `b4-gate/`, then copy the files to `~/sdn-hardware` on Boulder. If the Jenkinsfile changed, run
`python3 jenkins_setup.py` there with the VM credentials as JSON on stdin.
