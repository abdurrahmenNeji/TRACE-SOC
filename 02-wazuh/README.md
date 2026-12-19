# Part II · Collection and detection

The three Ubuntu guests on the Lenovo run Wazuh agents. The ASUS hosts `soc01`, a single Ubuntu VM with the Wazuh manager, Filebeat, indexer and dashboard. The manager decodes the logs and evaluates the rules. Filebeat forwards alerts to the indexer so the analyst can search them in the dashboard.

| Machine | File | Role |
| --- | --- | --- |
| Lenovo · admin01 | [30-trace-pfsense.conf](admin01/30-trace-pfsense.conf) | Accept pfSense firewall events from `10.10.10.1` on UDP 5514 |
| Lenovo · admin01 | [Wazuh input](admin01/wazuh-localfile.xml) | Collect the relay file `/var/log/trace-pfsense.log` |
| Lenovo · dmz01 | [Wazuh input](dmz01/wazuh-localfile.xml) | Collect access and error logs from the Nginx mount |
| ASUS · soc01 | [Custom detection](soc01/trace-pfsense-rules.xml) | Match the blocked HTTPS path and create a level 7 alert |

The rsyslog configuration and agent input fragments are examples based on the lab settings. Each agent fragment belongs inside an existing `ossec_config` block on the named machine. The rule XML comes from the project report. The manager’s integration code is in [Part III](../03-automation/live/wazuh/).

## What triggered rule 100110?

The pfSense decoder extracted the block action, protocol, addresses and ports. The custom rule selects events matching parent rule `87701` with source `10.10.30.10`, destination `10.10.10.1`, protocol TCP and destination port 443.

The analyst searched Wazuh with the following filter.

```text
agent.name:"admin01" AND rule.id:"100110"
```

## Other observations

- The first sudo event on `dmz01` matched rule `5403`. The marker `TRACE-USERS-001` also appeared under `user01`.
- A missing page produced HTTP 404 and rule `31101` from the Nginx access log.
- A forbidden directory produced HTTP 403 and rule `31301` from the Nginx error log.

Only rule `100110` enters the [live AI workflow](../03-automation/).
