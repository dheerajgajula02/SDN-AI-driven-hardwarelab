> **Current layout (2026-11-29):** one site, https://sdn.dhcp.win, served by `sdn-ui.service` from `/opt/sdn/ui`, with state in `/var/lib/sdn/ui`. The old `sdn-dj`, `sdn-walker` and `sdn-sang` hostnames redirect to it. The notes below describe the original four-site deployment.

# SDN team workspaces

Four HTTPS sites share the same sign-in as the lab Guacamole account. Signing in once opens all four; signing out revokes that browser session across all four.

| Public site | Controller NetBird listener | Current content |
| --- | --- | --- |
| https://sdn.dhcp.win | 10.9.8.126:8800 | Team hub placeholder and workspace links |
| https://sdn-dj.dhcp.win | 10.9.8.126:8801 | Dheeraj's SDN Trace UI |
| https://sdn-walker.dhcp.win | 10.9.8.126:8802 | Walker placeholder |
| https://sdn-sang.dhcp.win | 10.9.8.126:8803 | Sang placeholder |

The three placeholders say **Add your stuff here.** No DHCP/DNS application was implemented by this UI task.

## Deployment

```text
Browser → HTTPS / GCP nginx → NetBird → controller UI service → read-only Ryu API
```

GCP is the existing `instance-20260827-204955` VM, reached for administration through Tailscale `100.118.37.46`. Its NetBird address is `10.9.8.171`. Nginx proxies each hostname to its own controller port; it does not proxy arbitrary controller URLs or expose the OpenFlow listener.

The physical controller remains `10.200.0.70` on its management network. It was enrolled into the existing self-hosted NetBird deployment as `sdn-hardware-controller`, with address `10.9.8.126`. DNS updates, client subnet routes and server routes were disabled for this enrollment. The management IP, connected management route and default gateway were preserved. The one-time transfer file containing the user-provided setup key was removed after enrollment.

All controller-side application code is under **`/home/sdn/dj/sdn-ui`**. The existing Ryu path calculator stays under `/home/sdn/dj/sdn-trace`; Ryu did not need to be restarted for UI deployment.

| Component | Location |
| --- | --- |
| UI package | `/home/sdn/dj/sdn-ui/sdn_ui/` |
| Shared authentication database | `/home/sdn/dj/sdn-ui/private/auth.sqlite3`, mode 600 |
| Physical NSOT | `/home/sdn/dj/hardware-bootstrap/nsot.json` |
| UI inventory reference | `/home/sdn/dj/sdn-ui/nsot.json`, symlink to the existing physical NSOT |
| UI service template | `/etc/systemd/system/sdn-ui@.service` |
| GCP nginx vhosts | `/etc/nginx/sites-available/sdn-lab-ui.conf` |
| TLS certificate | GCP `/etc/letsencrypt/live/sdn-lab-uis/` |
| TLS reload hook | GCP `/etc/letsencrypt/renewal-hooks/deploy/sdn-ui-reload-nginx` |

The four instances are `sdn-ui@hub`, `sdn-ui@dj`, `sdn-ui@walker` and `sdn-ui@sang`. They bind only to the controller's NetBird address, not to all interfaces. The existing GCP nginx files remain unchanged; the new sites have their own file and private backups. Certbot handles certificate renewal and the scoped hook reloads nginx after this certificate renews.

## Trace interface

The UI was visually inspired by the authenticated [Netman interface](https://nmas.shiplabs.net/): a dark navigation sidebar, restrained panels, compact status indicators, tables and forms. The physical inventory and application behavior are this project's own.

- **Trace explorer:** source/destination inputs, live BFS/router lookup, highlighted candidate path, ingress/egress interfaces and DPIDs, router route/next hop, JSON export and an API-request copy button.
- **Live topology:** physical switch/router wiring, endpoint health, standby-link styling, device inspection and zoom controls. Live refresh runs every eight seconds and requests a new trace when link health changes.
- **NSOT inventory:** searchable devices, management/data interfaces, router/controller details, pending Host1 and protected-traffic requirements. It reads the existing physical NSOT rather than creating a second inventory.
- **Port events:** actual notifications recorded by Ryu, with local timestamps and reported states.

All path results remain explicitly **topology predictions**. The UI does not install flows, change ports, send test packets, prove Internet access or implement a forwarding application. Upstream hops stop at the router WAN boundary. An absent/unconfigured host is reported explicitly.

## Authentication and isolation

The shared account is initialized from the existing private lab credentials file. Only a salted PBKDF2 password hash is stored in the UI database. Session tokens are random, stored hashed in SQLite, expire after eight hours and are revocable. The shared `__Secure-sdn_session` cookie is Secure, HttpOnly, SameSite=Lax and scoped to `dhcp.win`. Login and logout require CSRF checks; repeated failed logins are bounded.

The UI forwards only the fixed read-only trace/status/topology endpoints. Authenticated users cannot reach `ofctl_rest` flow-write endpoints through these public sites. The placeholders have no controller proxy. Runtime secrets are excluded from version control; the project has a private state directory.

To refresh the account after an intentional lab-password change, run on the controller:

```sh
cd /home/sdn/dj/sdn-ui
/home/sdn/ryu/bin/python -m sdn_ui.server --initialize-from /home/sdn/dj/sdn-trace/machine-access.txt
```

## Development and later merge

Local source is `sdn_ui/`. Shared styles and navigation live in `static/style.css` and `static/app.js`; workspace names, hostnames and ports are defined in `sdn_ui/__init__.py`. The three placeholders are intentionally empty application spaces. Teammates can add their own view behind their hostname/port without changing Dheeraj's Ryu API. The shared layout/authentication can be retained when the team combines the views.

Deployment tools:

```sh
python3 tools/deploy_ui.py
python3 tools/deploy_ui_proxy.py
```

The first command installs/tests the controller project and starts the four services. The second validates GCP-to-controller NetBird connectivity, manages only the SDN nginx vhost file, validates nginx, and obtains the four-domain certificate when needed.

Tests and browser QA:

```sh
python3 -m unittest discover -s tests -p test_ui.py
node tools/test_ui_browser.cjs
```

The browser runner uses Playwright, reads credentials privately and saves actual browser screenshots and a result manifest. It verifies public HTTPS login, shared sign-in, trace/router results, NSOT filtering, device inspection, JSON export, placeholders, mobile navigation and shared sign-out. The pure Python UI server has no additional Python package dependencies.

## Installed-flow comparison

The DJ trace result includes a Flow-rule cross-check panel below the BFS result. It lists the expected BFS output, modelled rule output, verdict and matched table/priority/cookie for each hop, including HP multi-table transitions. It explicitly distinguishes a calculated path from an installed-rule drop or mismatch. Rows after the first issue are marked not reached, with conditional local assessments. Router rows remain route lookup only.

Optional packet details supply a known source data ingress, source IPv4, VLAN and MAC addresses when rules need those fields; unspecified fields stay unknown. No traffic or configuration is generated. Export JSON and Copy API request include the packet model/validation or supplied fields, respectively. Unsupported or incomplete evidence is unverified. Agreement between rules and BFS never proves packet delivery.

## AI action modes (simulation stage)

The DJ workspace now links to `/ai`, using the same shared login. HITL is fixed to Jev; AUTO offers Jev or MCP with configured DeepSeek/Muse selection. Yes/Reject, exact action JSON, mode settings, simulated receipts and history are implemented. All device handlers remain absent: the page tests saved scenarios only. Simulation POST routes use the existing session/CSRF/origin protections; no controller write endpoint is proxied. See [AI_MODES_STATUS.md](AI_MODES_STATUS.md) and [evidence](evidence/20261115T202556Z_ai_modes/README.md).
