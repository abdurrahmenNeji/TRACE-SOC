<a name="top"></a>
<h1 align="center">
  <img src="assets/case-file.webp" width="100%" alt="TRACE-SOC — From firewall log to analyst review. Abdurrahmen Neji, Advanced Network Security.">
</h1>

<p align="center">
  <a href="#network"><strong>pfSense</strong></a> ◈
  <a href="#monitoring"><strong>Wazuh</strong></a> ◈
  <a href="#automation"><strong>Local AI</strong></a> ◈
  <a href="#architecture"><strong>Map</strong></a> ◈
  <a href="#replay"><strong>Replay</strong></a>
</p>

I built **TRACE-SOC**, a two-computer Security Operations Center lab, for my Advanced Network Security course at ISG Tunis. I wanted to see how much an analyst could learn about a blocked connection without logging in to each machine separately.

**pfSense** enforces the network policy. **Wazuh** collects firewall, web server and host logs. When a specific rule fires, **n8n** asks a local **Qwen3** model to draft a note. The analyst gets the original record, the draft and a search for related events in one report.

<p align="center">
  <picture>
    <source media="(max-width: 640px)" srcset="assets/tools-mobile.webp">
    <img src="assets/tools.webp" width="100%" alt="Network and monitoring tools include VMware, pfSense, Docker, NGINX and Wazuh. Automation uses Python, Node.js, n8n, Ollama and Qwen3.">
  </picture>
</p>

## How the two computers work together

| Where | What runs there | What crosses the network |
| --- | --- | --- |
| **Lenovo · VMware** | A pfSense firewall and three Ubuntu guests in separate zones | Wazuh agents send events to the ASUS. The ADMIN guest also collects firewall decisions. |
| **ASUS · VMware** | `soc01` hosts the Wazuh manager, Filebeat, indexer and dashboard | A Python integration sends alerts for rule `100110` back to the Lenovo over HTTPS. |
| **Lenovo · Windows** | A Node.js receiver, n8n and Ollama | The receiver delivers alerts locally. The model request and generated case files stay on this computer. |

<details>
<summary><strong>Follow the connections, ports and SSH forwards</strong></summary>

```mermaid
flowchart TD
  subgraph lab["Lenovo · VMware"]
    D["dmz01 · web server"] -->|"TCP 443 attempt"| F["fw01 · pfSense"]
    F -->|"Firewall decisions · UDP 5514"| A["admin01 · rsyslog and Wazuh agent"]
    U["user01 · Wazuh agent"]
  end
  subgraph siem["ASUS · soc01"]
    W["Wazuh manager"]
    W -->|"Filebeat"| I["Indexer"]
    I --> V["Wazuh dashboard"]
    W -->|"Rule 100110"| P["Python integration"]
  end
  subgraph review["Lenovo · Windows"]
    R["Node.js receiver and queue"] -->|"Webhook · 5688"| N["n8n"]
    N -->|"Selected fields · 11434"| Q["Ollama · Qwen3 4B"]
    Q -->|"Draft"| N
    N -->|"Checked result"| C["Node.js · HTML and JSON"]
  end
  A -->|"Firewall and host logs · TCP 1514"| W
  D -->|"Nginx and host logs · TCP 1514"| W
  U -->|"Host logs · TCP 1514"| W
  P -->|"HTTPS · 5690"| R
  classDef nodeA fill:#160c2b,stroke:#ab74ed,color:#f3e8ff
  classDef nodeB fill:#311762,stroke:#c084fc,color:#fff
  classDef nodeC fill:#102440,stroke:#38bdf8,color:#e0f2fe
  class D,F,A,U,R,N,Q nodeA
  class W,P,I,V nodeB
  class C nodeC
```

In the [two-computer setup](03-automation/#how-the-two-computer-run-worked), the ASUS used an SSH local forward for agent traffic into `soc01` and a reverse forward for the HTTPS connection back to the Lenovo. The firewall's syslog feed stayed on the ADMIN segment.

</details>

<a name="network"></a>

## 1 · Network segmentation with pfSense

The same web server needs to serve visitors and accept maintenance connections. I gave each task a different network path. **USERS** can browse the site. **ADMIN** can also manage the server over SSH. The web server sits in a **DMZ** with restricted access to both internal zones.

| Zone | Host | What I tested |
| --- | --- | --- |
| ADMIN · `10.10.10.0/24` | `admin01` | SSH to the web server succeeded. The firewall management port was reachable. |
| USERS · `10.10.20.0/24` | `user01` | The site returned HTTP 200 over HTTPS. SSH to the server and HTTPS to the firewall timed out. |
| DMZ · `10.10.30.0/24` | `dmz01` | The site redirected HTTP to HTTPS. pfSense logged a block when the server tried to reach the firewall's ADMIN address on TCP 443. |

**Rule order matters.** In the original USERS policy below, I allowed DNS to the firewall and web traffic to the DMZ first. I then blocked other private destinations before allowing general internet access. Otherwise, a broad HTTPS rule could also allow access to an internal management page.

<p align="center">
  <img src="assets/pfsense-users.png" width="100%" alt="pfSense USERS rules. DNS and web access to the DMZ come before the private network block. Internet HTTP and HTTPS follow it.">
</p>

When I added monitoring, I placed a narrow exception above the private network block for agent traffic to the ASUS. TCP `1514` carries events and `1515` handles enrollment.

On `dmz01`, [Docker Compose](01-network/dmz01/compose.yaml) runs Nginx. The [Nginx configuration](01-network/dmz01/nginx.conf) redirects HTTP to HTTPS and writes separate access and error logs. A bind mount makes both files available to the host's Wazuh agent.

[Network topology, policy and test results →](01-network/)

<a name="monitoring"></a>

## 2 · Central monitoring with Wazuh

I collected two kinds of evidence. Each Ubuntu agent reports activity on its own host. The firewall sends its decisions by syslog to [rsyslog on `admin01`](02-wazuh/admin01/30-trace-pfsense.conf), where a [Wazuh input](02-wazuh/admin01/wazuh-localfile.xml) watches `/var/log/trace-pfsense.log`.

On the ASUS, the manager decodes each record and evaluates the rules. Filebeat forwards generated alerts to the indexer so I can search across hosts in the dashboard.

| Evidence source | Test event | How it appeared in Wazuh |
| --- | --- | --- |
| Ubuntu on `dmz01` | First use of `sudo` by the test account | Rule `5403` |
| Ubuntu on `user01` | A command carrying the marker `TRACE-USERS-001` | The marker appeared under the USERS agent |
| [Nginx access log](02-wazuh/dmz01/wazuh-localfile.xml) | Missing page, HTTP 404 | Rule `31101` |
| [Nginx error log](02-wazuh/dmz01/wazuh-localfile.xml) | Forbidden directory, HTTP 403 | Rule `31301` |
| pfSense `filterlog` | DMZ server tried to reach firewall management | Custom rule `100110`, level 7 |

### How a firewall decision becomes an alert

The `pf` decoder extracts the action, addresses, protocol and ports. My [custom XML rule](02-wazuh/soc01/trace-pfsense-rules.xml) builds on the built-in block rule `87701`. It matches traffic from `10.10.30.10` to `10.10.10.1` on TCP `443`. Only this particular detection enters the automated review workflow.

<p align="center">
  <img src="assets/wazuh-events.png" width="100%" alt="Wazuh events showing the reporting agent admin01, the DMZ firewall block description, level 7 and rule 100110.">
</p>

**Why does the dashboard say `admin01`?** The agent name identifies the collector. The field `data.srcip` identifies the machine that initiated the connection, which was `dmz01`. That distinction matters when several devices send logs through the same relay.

<details>
<summary><strong>Inspect the rule and the dashboard search</strong></summary>

```xml
<rule id="100110" level="7">
  <if_sid>87701</if_sid>
  <srcip>10.10.30.10</srcip>
  <dstip>10.10.10.1</dstip>
  <protocol type="pcre2">^tcp$</protocol>
  <dstport type="pcre2">^443$</dstport>
  <description>TRACE: pfSense blocked dmz01 from reaching the firewall on HTTPS.</description>
</rule>
```

The dashboard filter below finds the alerts collected through the ADMIN relay.

```text
agent.name:"admin01" AND rule.id:"100110"
```

The rule uses the lab's addresses. A deployment with different subnets also needs matching changes in the workflow's input checks.

</details>

[Agent inputs, log collection and detection rules →](02-wazuh/)

<a name="automation"></a>

## 3 · AI-assisted review with n8n, Ollama and Qwen3

Wazuh raises the alert before any model runs. I use Qwen3 4B to turn the decoded fields into a short explanation that an analyst can verify against the original record.

The [Python integration](03-automation/live/wazuh/custom-trace-soc) verifies the receiver certificate and forwards the alert. The [Node.js receiver](03-automation/live/intake.mjs) checks the sender address, token, manager and rule. It saves the alert to a local queue before acknowledging delivery. If n8n is unavailable, the worker keeps the alert and retries.

<p align="center">
  <img src="assets/n8n-workflow.png" width="100%" alt="Live n8n execution. The Wazuh webhook leads to evidence validation, the local Qwen request and the analyst note check. The lower branch skips inference.">
</p>

### What the model sees and what the code checks

1. **Validate the alert.** The [n8n workflow](03-automation/trace-soc-workflow.json) reads the event ID, time, rule, agent, manager and connection fields. A missing destination or an unexpected port stops the model call.
2. **Build the prompt.** The workflow sends selected fields to `qwen3:4b` through Ollama on `127.0.0.1:11434`. It keeps the raw firewall line separately for the analyst. The model receives no credentials or tools to change the firewall.
3. **Request three fields.** `observation` describes the blocked connection. `unknown` states what the event cannot establish about intent. `next_check` suggests a read-only comparison with related events.
4. **Check the answer.** JavaScript parses the JSON and checks for both IP addresses, the port and the block decision. An unfamiliar IP, incomplete response or relative time such as “the last five minutes” sends the case to manual review.
5. **Write the case.** The [case writer](03-automation/run-case.mjs) creates HTML for the analyst and JSON for later processing. The workflow calculates a search window five minutes either side of the **event timestamp**, so the same search still works when an older alert is replayed.

<p align="center">
  <img src="assets/analyst-report.png" width="100%" alt="Generated HTML report with the Wazuh evidence on the left and Qwen's observation, uncertainty and suggested check on the right. Human review is pending.">
</p>

These checks catch specific mistakes. They cannot establish whether a connection was malicious or guarantee that a draft is correct. The analyst can expand the original firewall record, run the suggested Wazuh search and decide whether to investigate.

<details>
<summary><strong>What happens when a check fails?</strong></summary>

| Example | Workflow result |
| --- | --- |
| A different rule reaches the local workflow | `outside_scope`. The model is skipped. |
| A required field is missing or the connection differs from the rule | `manual_review` before the model call. |
| The model returns invalid JSON, adds an IP or omits a required field | `manual_review` with the reason for the failed check. |
| The draft passes the checks | `awaiting_analyst_review`. A person still makes the decision. |

The live receiver accepts only rule `100110` from `soc01`. The separate scope check in n8n also covers direct webhook submissions and sample replays.

</details>

### One connection can generate several alerts

In the recorded lab test, the DMZ server sent a TCP SYN and retried twice while waiting for a response. All three packets used the same source port and TCP sequence number. The Wazuh search went from 18 to 21 matches.

<p align="center">
  <img src="assets/connection.svg" width="100%" alt="Three SYN packets one second apart shared source port 50078 and TCP sequence number 864629646. The filtered Wazuh count increased by three.">
</p>

This is different from receiving the **same alert twice**. The receiver uses the manager name and Wazuh alert ID to recognize a repeated delivery. Separate packet records have their own alert IDs and remain available for investigation. An analyst still needs to decide which records belong to the same incident.

[Workflow, receiver and case generation →](03-automation/)

<a name="replay"></a>

## Run a sample case on one Windows computer

The full lab uses two computers. To try the review stage on its own, the repository includes a [synthetic firewall alert](03-automation/firewall-alert.json) with ID `example-100110-001`.

1. Install Node.js 24 with npm and Ollama for Windows. Start Ollama and run `ollama pull qwen3:4b`.
2. In [`03-automation`](03-automation/), double-click `01 Start TRACE.cmd`. Leave the window open while it sets up n8n and publishes the local webhook.
3. Open `http://127.0.0.1:5688`, complete local setup if prompted and open **TRACE-SOC | Local alert review (example)**.
4. Double-click `02 Run firewall case.cmd`. Inspect **Executions** in n8n and open the generated HTML and JSON files in `03-automation/cases/`.

The [replay guide](03-automation/#replay-on-one-windows-computer) explains the launcher and the manual trigger. The public repository includes example configurations reconstructed from the lab. Each deployment keeps its own credentials and generated cases locally.

<img src="assets/energy-divider.svg" width="100%" alt="">

<a name="architecture"></a>

## Full architecture map

The map brings together the network zones, firewall policy, Wazuh detections and review workflow. [Open the full-resolution image (4320 × 7680)](https://github.com/user-attachments/assets/fceb843b-1854-4272-98d6-d785bc1f1db3).

<p align="center">
  <a href="https://github.com/user-attachments/assets/fceb843b-1854-4272-98d6-d785bc1f1db3">
    <img src="https://github.com/user-attachments/assets/fceb843b-1854-4272-98d6-d785bc1f1db3" width="100%" alt="TRACE_SOC_Full_Map — Complete TRACE-SOC architecture, network policies, monitoring, automation and analyst review">
  </a>
</p>

<p align="center">
  <a href="#top">↑ Back to top</a> &nbsp; ◈ &nbsp;
  <a href="https://github.com/abdurrahmenNeji">Abdurrahmen Neji</a> &nbsp; ◈ &nbsp;
  <a href="https://www.linkedin.com/in/neji-abdurrahmen/">LinkedIn</a> &nbsp; ◈ &nbsp;
  <a href="assets/NOTICE.txt">Icon credits</a>
</p>
