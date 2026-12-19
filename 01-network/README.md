# Part I · Network segmentation

The Lenovo hosts four VMware guests. The pfSense VM routes between three isolated LAN segments and uses VMware NAT for its WAN. Each Ubuntu machine has one interface in its own zone.

![TRACE SOC zone addressing and firewall policy](topology.png)

| Source | Service | Observed result |
| --- | --- | --- |
| ADMIN, `admin01` | SSH to the DMZ web server | Login succeeded |
| USERS, `user01` | HTTPS to the DMZ web server | HTTP 200 |
| USERS, `user01` | DMZ SSH and firewall management HTTPS | Both connections timed out |
| DMZ, `dmz01` | Firewall ADMIN address on TCP 443 | pfSense recorded a block |
| DMZ, `dmz01` | Local website on ports 80 and 443 | HTTP 301 redirect, then HTTP 200 with the lab certificate |

The DMZ block is the event traced in [Part II](../02-wazuh/). A timeout alone leaves the cause open. The firewall record supplies the decision, source, destination and port.

## Web service

[Compose](dmz01/compose.yaml) and [Nginx](dmz01/nginx.conf) show the final logging layout, including the host mount added during Part II. These are examples reconstructed from the lab configuration. The example assumes a VM with address `10.10.30.10`, a local `html/index.html`, and a locally generated `certs/server.crt` and `certs/server.key` for that address. The directory `/var/log/trace-nginx` holds the two logs collected by the agent.

For monitoring, each zone has a specific outbound exception from its enrolled host to the ASUS on TCP 1514, with TCP 1515 used for enrollment. Those exceptions precede the general private-network block.
