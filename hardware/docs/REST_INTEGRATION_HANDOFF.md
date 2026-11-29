# REST integration boundary for our part

Dheeraj owns controller REST/shared UI integration. Walker owns DHCP; Sang owns DNS; Walker and Sang own network/forwarding setup. This document defines the integration boundary without changing their applications.

## Our deployed interfaces

| Controller endpoint | Authenticated DJ UI endpoint | Behavior |
|---|---|---|
| `GET /lab9/trace?src=...&dst=...` | `GET /api/trace?src=...&dst=...` | BFS/router prediction plus installed-flow comparison |
| `GET /lab9/trace/status` | `GET /api/status` | Trace version/mode and recent port events |
| `GET /lab9/trace/topology` | `GET /api/topology` | Observed topology and source status |
| Shared physical NSOT | `GET /api/inventory` | Public-safe inventory fields, no credentials |

Controller REST remains private at `10.200.0.70:8080`; DJ UI is `https://sdn-dj.dhcp.win`. Trace responses keep `forwarding_verified:false` and `packet_delivery_verified:false`; a predicted route does not itself prove packet delivery. Packet-model input is optional via the `packet` JSON parameter. Unknown/incomplete inputs receive a clear error, and missing collection remains unavailable rather than being invented.

## DHCP/DNS contracts to match with their implementations

These paths exist in the **virtual reference** and are compatibility candidates, not proof that the hardware apps are deployed or an instruction for teammates to change their code:

| Owner | Reference paths |
|---|---|
| Walker / DHCP | `GET /lab9/dhcp/status`; `POST /lab9/dhcp/config` |
| Sang / DNS | `GET /lab9/dns/status`; `GET /lab9/dns/check?domain=...`; `POST /lab9/dns/blacklist`; `POST /lab9/dns/config` |

Integration needs the actual endpoint/method, request and response JSON, unavailable/error responses, application version, enabled-state semantics and deployment address. For writes, also identify required authentication/CSRF, ownership of any changed rules, validation, expiry/undo and read-back behavior. The reference router attachment, addressing, priorities and cookies are not hardware facts and must not be copied blindly.

## Work on our side

- Add only explicit, agreed application routes to the backend adapter; keep the raw controller write API private.
- Reuse the existing shared SDN session and protect public state-changing requests with the appropriate validation/CSRF controls.
- Show the actual request/returned JSON and application status. If an app is absent, show unavailable rather than successful fixture data.
- Keep app internals, packet processing and network forwarding with their owners.
- Test adapters locally with clearly labelled fixtures, then repeat against the real APIs and save evidence.
- Verify trace/rule behavior after their forwarding baseline is installed. Complete real-traffic/host checks when the host is available.

No new application endpoint or forwarding rule was enabled by preparing this handoff.
