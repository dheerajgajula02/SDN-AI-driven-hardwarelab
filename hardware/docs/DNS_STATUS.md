# DNS filtering and HTTP block-page status

Updated 2026-11-17 UTC (2026-11-16 MST).

The controller integration is deployed. An isolated client on OVS1 passed safe DNS, blocked DNS, allowed HTTPS, and the custom HTTP block-page test. The physical host's DNS was confirmed by the user; its final browser acceptance remains pending because the user is at home without the laptop. Do not ask the user to change that laptop remotely or describe the isolated test as a laptop test.

Evidence and screenshot captions: [DNS evidence](evidence/20261117T003119Z_dns_filter/README.md). Machine-readable results: `acceptance.json`, `packet-verification.json`, `final-health.json` in that folder.

## Request lifetime

1. The gateway app learns an eligible host's IP/MAC/attachment from ARP. Management and transit ports are excluded.
2. DNS UDP/53 is sent to the controller. Our DNS app reads `/home/sdn/dj/.dns.source`; the working request is `http://52.86.141.106/check?url=google.com`. The source file's `/check/url=...` example is invalid. The original file and Vim swap are preserved.
3. A verified `good` verdict forwards the original DNS request through OVS1 → OVS2 → Arista2 → router. The real resolver reply follows the reverse physical path. No FLOOD or ALL outputs are used.
4. A verified `bad` verdict returns `192.168.100.2` for A/ANY, TTL 10. Other supported question types receive NODATA. The client reaches the actual HTTP endpoint using ARP and scoped TCP forwarding. The page shows the domain and recorded verdict reason.
5. An API timeout/invalid response allows the original request through and records `unavailable`, rather than claiming a good verdict. This policy was selected by the user. Unit tests cover failures; the live verdict service was not deliberately interrupted.

Verdict lookups use a 2.5-second timeout and a 30-second cache. Two workers and a bounded queue keep HTTP lookup I/O out of the OpenFlow event handler. Raw decisions remain in private JSONL. The UI is at `https://sdn-dj.dhcp.win/#/dns` behind the existing shared login.

## Deployment and rule ownership

- Controller code: `/home/sdn/dj/sdn-dns`; Ryu override `zzz-dj-dns.conf` retains bootstrap, REST, trace, Walker DHCP and gateway apps.
- HTTP endpoint on OVS1: `/home/sdn/dj/sdn-block-page`, interface `dj-block`, OpenFlow port 100, `192.168.100.2/24`, MAC `de:44:4a:44:4e:02`. The source is also kept in the controller DNS project. The address is excluded from the router's DHCP allocation range.
- OVS1 services: `sdn-dns-block-endpoint.service` and `sdn-dns-block-page.service`. HTTP binds only the data-side VIP, not management.
- DNS namespace: `0x444A444E00000000/0xffffffff00000000`. Four priority-140 bootstrap rules on each of OVS1, OVS2, Arista2; scoped page TCP rules use priority 180 and idle timeout 60. The gateway's existing ARP punts are reused.
- User-requested web rules: 12 rules total, priority 110, cookie `0x444A57420001`, IPv4 TCP 80/443 in both directions, scoped to `192.168.100.100` and its learned MAC on OVS1 port 4. They have no idle/hard timeout; they are manual rules, not a reboot-persistent forwarding service. Manifest: `/home/sdn/dj/sdn-dns/web-tests/20261117T003726Z/manifest.json`. `tools/web_access_rules.py --remove <manifest>` removes only exact owned rules.
- No DNS/gateway forwarding through HP or Arista1. The HP alternate route is unsupported and must not be claimed as working failover.

No NAT configuration was added: the Cisco router already translates the data subnet for allowed Internet requests. No management interface/address/default route, teammate code, external verdict service, shared NSOT, GCP/nginx configuration or AI execution behavior was changed. The new OVS1 data endpoint is intentional. Ryu was restarted for loading/fixing the app and for bounded temporary-client profiles; the shared process briefly reconnects its datapaths at each restart. Only our DJ UI service was restarted for the DNS API route.

## Fixed explanation-history defect

The initial page reason lookup searched only the latest 200 decisions. Enough allowed requests could evict a blocked record and leave a generic page. A separate bounded last-blocked-per-domain registry now preserves that reason; startup replays original private JSONL records with their timestamps. A later verified good verdict removes an obsolete block reason. Unavailable lookups do not fabricate a verdict. History eviction/replay regressions pass. Original records were not rewritten.

## Verification

- Controller: 19 DNS tests, 21 gateway regression tests and 20 UI tests passed. One local web-rule planner test passed.
- Temporary namespace client `192.168.100.3`, MAC `de:44:4a:54:45:03`, OVS1 port 101: all four network checks passed. Records explicitly say `isolated-netns-test`.
- Final PCAPs contain 53 client, 33 OVS1 uplink and 14 page-interface frames. Independent decoding confirms the blocked A answer is the page IP, blocked queries do not leave the uplink, safe DNS and HTTPS cross the uplink, the page returns HTTP 200, and there are no broadcast frames on that captured uplink. Client-origin ARP broadcasts are intercepted before fabric forwarding.
- Twelve browser/API checks passed, including the authenticated DNS view, actual page preview, no JavaScript errors and all four public workspace health endpoints.
- Cleanup verified: namespace, veth/port 101, per-namespace DNS file, temporary Ryu profile and test-cookie rules removed. Management interface/default route match the pre-test snapshot. Five datapaths are connected; the page is ready; DNS reports no flow errors; all 12 real-host web rules remain.

The first namespace trial reached flow installation before datapaths were ready and returned HTTP 404; it cleaned up. The next run passed probes but its PCAP readers had not drained before shutdown. Both are retained as earlier attempts. Readiness checks and immediate packet capture were corrected; the final run passed probes with nonempty captures. Initial page-start readiness also required a bounded wait before deployment could proceed. These failures are not counted as successful packet evidence.

## Remaining acceptance and limits

- The physical laptop's final browser result is unverified. Saved physical captures show successful DNS and TCP web exchanges; an HTTP page request was logged, but that does not prove what the browser displayed.
- The physical capture includes TLS traffic to `8.8.8.8:443`. It can be encrypted DNS and therefore a bypass of UDP/53 filtering; encrypted contents were not decrypted, and the exact unexpected browser URL was not confirmed. No browser setting or encrypted-DNS blocking policy was changed.
- This stage handles IPv4 UDP/53 and an HTTP page demonstration. It does not enforce DNS-over-HTTPS, DNS-over-TLS, TCP DNS, IPv6 or clean HTTPS redirection to a custom page. Allowed web forwarding is TCP 80/443, not UDP/443.
- OVS2's physical USB adapter mapping/client test remains pending. General network forwarding, HP alternate-path traffic failover and the team's final DHCP/DNS/Internet acceptance remain separate.
- AI remains read-only/simulated as previously agreed. No inference or automatic device actions were added by this work.

Read-only AI analysis can resume using this honestly labelled baseline. Physical-host acceptance, encrypted-DNS policy and team forwarding/failover validation remain necessary before claiming comprehensive enforcement or enabling automatic hardware responses.
