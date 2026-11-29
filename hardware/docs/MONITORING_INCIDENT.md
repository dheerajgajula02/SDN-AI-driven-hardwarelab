# Legacy management-switch SNMP incident

During the first monitoring rollout, the Cisco C3750 management switch (10.200.0.69, IOS 12.2(55)SE6) repeatedly restarted. This interrupted SSH and the controller's upstream connectivity, producing intermittent public-site timeouts. No management port, VLAN, management address or physical-lab route was changed.

The switch's own `show version` reported:

> System returned to ROM by address error at PC 0x1BD2A98, address 0x0

Its crash log reported a possible null-pointer dereference. Archived system-uptime observations repeatedly fell back to about 128 seconds between failed reads. During the earlier collector pause, uptime continued increasing; after the longer pause, read-only SSH reported **3 hours, 24 minutes** of uptime. This strongly associates the repeated failures with the new broad SNMP walks. The exact OID/firmware defect has not been isolated; no further crash reproduction is planned.

The collector now has an explicit code guard rejecting SNMP requests to .69. That device is collected through pinned-host-key SSH with a fixed list: version/uptime, CPU, memory statistics, interfaces and environmental status. Its new monitoring-only SNMP community was removed and the configuration saved. Existing raw observations, including failures and unusual values, remain archived unchanged. The other four appliance SNMP collectors continue operating.

Temporary local ARP-cache and controller NetBird relay settings used during diagnosis were removed. Interface/IP/VLAN/routing configuration and OpenFlow rules were preserved. Prometheus and Grafana changes are confined to the new SDN job and organization/dashboard.

Private evidence:

- `setup-evidence/10.200.0.69-monitoring-mgmt-reset-cause.json`
- `setup-evidence/10.200.0.70-monitoring-mgmt-uptime-history.json`
- `setup-evidence/10.200.0.69-monitoring-remove-only-new-management-snmp-community.json`
- `setup-evidence/10.200.0.70-monitoring-ssh-health-first.json`

See `MONITORING_STATUS.md` for the final acceptance checks. A firmware change is outside this monitoring deployment.
