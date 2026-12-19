# TRACE-SOC

<img width="4320" height="7680" alt="TRACE_SOC_Full_Map" src="https://github.com/user-attachments/assets/fceb843b-1854-4272-98d6-d785bc1f1db3" />

A two-computer Security Operations Center lab for Advanced Network Security.

**What happens when a web server in the DMZ tries to reach the firewall’s management page?** In this lab, pfSense blocks the connection. Wazuh detects that specific policy violation. A local n8n workflow uses Qwen to draft an analyst note and keeps the original evidence available for a human decision.

## Follow one connection across the lab

```mermaid
flowchart LR
  subgraph lab["Lenovo · VMware"]
    D["dmz01"] -->|"HTTPS attempt"| F["pfSense · fw01"]
    F -->|"Block log · UDP 5514"| A["admin01 · rsyslog and Wazuh agent"]
  end
  subgraph siem["ASUS · VMware"]
    W["soc01 · Wazuh rule 100110"]
  end
  subgraph review["Lenovo · Windows"]
    R["HTTPS receiver"] -->|"Local webhook"| N["n8n"]
    N -->|"Selected fields"| Q["Ollama · Qwen3 4B"]
    Q -->|"Draft"| N
    N -->|"Checked result"| C["HTML and JSON for review"]
  end
  A -->|"Agent events · TCP 1514"| W
  W -->|"Alert JSON · HTTPS 5690"| R
```

The connection originates on `dmz01`. The alert lists `admin01` as the reporting agent because it collected the firewall log. The decoded source IP identifies the machine that made the connection.

## Three parts

| Part | What to inspect | Where it runs |
| --- | --- | --- |
| [I. Segmentation and access policy](01-network/) | Three zones, access tests and the HTTPS service | Lenovo virtual machines |
| [II. Central monitoring](02-wazuh/) | Log collection, the pfSense decoder and [rule 100110](02-wazuh/soc01/trace-pfsense-rules.xml) | Lenovo agents and the ASUS Wazuh VM |
| [III. Local AI review](03-automation/) | The [Python sender](03-automation/live/wazuh/custom-trace-soc), [Node.js receiver](03-automation/live/intake.mjs), [n8n workflow](03-automation/trace-soc-workflow.json) and [case writer](03-automation/run-case.mjs) | ASUS sends alerts to Lenovo |

## Try it on one Windows computer

The [sample replay](03-automation/#replay-on-one-windows-computer) runs with Node.js, n8n and Ollama. It feeds a synthetic Wazuh record to the same review logic used for live alerts. You can inspect [the sample](03-automation/firewall-alert.json) before running it.

The lab demonstration used two computers and a live firewall event. This distribution includes the source, a network diagram and configuration examples reconstructed from the lab report. It keeps the lab’s private address plan for the rule checks. Each deployment creates its own credentials and case files locally.
