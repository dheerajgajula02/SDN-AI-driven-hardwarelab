# DNS filter (standalone)

`dns_filter.py` and `mixed_switch_13.py` are the standalone Ryu DNS filter written for the lab. Run it on its own with
`ryu-manager dns_filter.py`. It is **not** loaded by the production controller.

On the hardware, DNS filtering runs as `controller/dns/dns_app.py` inside the shared Ryu process. That app uses the
same verdict service (`/etc/sdn/dns.source`).
