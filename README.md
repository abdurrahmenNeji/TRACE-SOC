<a name="top"></a>
<h1 align="center">
  <img src="assets/case-file.webp" width="100%" alt="TRACE-SOC — From firewall log to analyst review. Abdurrahmen Neji, Advanced Network Security.">
</h1>

<p align="center">
  <a href="#demo"><strong>Demo walkthrough</strong></a> &nbsp; ◈ &nbsp;
  <a href="#architecture"><strong>Full architecture</strong></a> &nbsp; ◈ &nbsp;
  <a href="#source"><strong>Explore the code</strong></a> &nbsp; ◈ &nbsp;
  <a href="#replay"><strong>Try it locally</strong></a>
</p>

<a name="demo"></a>

## Why did one connection attempt produce three alerts?

I built **TRACE-SOC**, a two-computer Security Operations Center lab, for my Advanced Network Security course at ISG Tunis. It takes a pfSense firewall event through Wazuh detection and an n8n workflow. A local Qwen model drafts an analyst note that I can check against the original log.

In the recording, I test the firewall’s management port from two network zones. The ADMIN workstation connects. The DMZ web server times out. **On the Lenovo**, pfSense logs three blocked packets. **On the ASUS**, the Wazuh search jumps from **18 to 21 matches**.

<p align="center">
  <img src="assets/connection.svg" width="100%" alt="Selected pfSense log fields. At 19:47:35, 19:47:36 and 19:47:37 the firewall blocked TCP SYN packets with source port 50078 and sequence number 864629646. Wazuh hits rose from 18 to 21.">
</p>

The clue is in the three TCP SYN packets. Each follows the same route with source port `50078` and sequence number `864629646`. The DMZ server sent its opening packet, waited for a reply and retried twice. **One connection attempt explains all three alerts.**

### The 34-second demo, step by step

| Time | What to watch for |
| :--- | :--- |
| `00:00` | **Access test.** I run `nc -vz -w 3 10.10.10.1 443` from two Lenovo VMs. The timeout tells me the connection failed. The firewall log tells me why. |
| `00:06` | **Two screens.** The Wazuh agent on `admin01` forwards the pfSense records to `soc01`. My [custom rule](02-wazuh/soc01/trace-pfsense-rules.xml) raises a level 7 alert for each matching block. |
| `00:11` | **Automatic handoff.** Wazuh sends rule `100110` alerts back to the Lenovo. The receiver queues each new alert and calls the n8n webhook. |
| `00:16` | **Evidence check.** n8n checks the action, IP addresses, protocol and destination port before passing selected fields to the model. |
| `00:19` | **Local AI.** Qwen3 4B runs through Ollama. It drafts an observation, explains what the log leaves uncertain and suggests a follow-up check. |
| `00:24` | **Case files.** Node.js saves the result as a readable HTML report and a structured JSON file. |
| `00:28` | **Human review.** I expand the original firewall record and compare it with the draft. The report includes a Wazuh query for the five minutes on either side of the alert. |

**Why does the alert name `admin01`?** That machine collected the firewall log. The source field, `data.srcip`, points to `10.10.30.10`, the DMZ web server that actually sent the packet.

<details>
<summary><strong>Inspect the alert shown in the report</strong></summary>

The video follows Wazuh alert `1796928456.83983` from the workflow into the HTML report. These fields tie the draft back to the recorded event.

| Field | Recorded value |
| --- | --- |
| Wazuh timestamp | 10 December 2026 at 18:47:36.966 UTC, or 19:47:36.966 in Tunis |
| Manager and reporting agent | `soc01` and `admin01` |
| Source | `dmz01` · `10.10.30.10:50078` |
| Destination | `fw01` · `10.10.10.1:443` |
| Decision | `block` · TCP · rule `100110` · level 7 |

I used this filter to find the matching alerts in Wazuh.

```text
agent.name:"admin01" AND rule.id:"100110"
```

The report narrows the search to the blocked connection. For this alert, the suggested UTC window runs from `18:42:36.966` to `18:52:36.966`.

```text
rule.id:"100110" AND data.srcip:"10.10.30.10" AND data.dstip:"10.10.10.1" AND data.dstport:"443"
```

The **3.07 seconds** shown in n8n measure that workflow execution. Collection, transport and writing the report are separate steps.

</details>

<img src="assets/energy-divider.svg" width="100%" alt="">

<a name="architecture"></a>
<p align="center">
  <img src="assets/lab.webp" width="100%" alt="Architecture — Inside the two-computer lab">
</p>

The **Lenovo** runs pfSense and three Ubuntu guests across ADMIN, USERS and DMZ. The **ASUS** hosts the Wazuh server, indexer and dashboard. Alerts travel back to the Lenovo for local analysis. The reviewer can always check the firewall evidence before deciding what to do.

<p align="center">
  <a href="https://github.com/user-attachments/assets/fceb843b-1854-4272-98d6-d785bc1f1db3"><strong>Open the full map at 4320 × 7680</strong></a>
</p>

<p align="center">
  <a href="https://github.com/user-attachments/assets/fceb843b-1854-4272-98d6-d785bc1f1db3">
    <img src="https://github.com/user-attachments/assets/fceb843b-1854-4272-98d6-d785bc1f1db3" width="100%" alt="TRACE_SOC_Full_Map — Network segments, firewall policy, Wazuh detection, n8n, Ollama and the analyst report">
  </a>
</p>

<details>
<summary><strong>Trace the network paths and ports</strong></summary>

```mermaid
flowchart TD
  subgraph lab["Lenovo · VMware"]
    D["dmz01"] -->|"TCP 443 attempt"| F["pfSense · fw01"]
    F -->|"Block log · UDP 5514"| A["admin01 · rsyslog and Wazuh agent"]
  end
  subgraph siem["ASUS · VMware"]
    W["soc01 · Wazuh rule 100110"]
  end
  subgraph review["Lenovo · Windows"]
    R["HTTPS receiver"] -->|"Local webhook · 5688"| N["n8n"]
    N -->|"Selected fields · 11434"| Q["Ollama · Qwen3 4B"]
    Q -->|"Draft"| N
    N -->|"Checked result"| C["Node.js · HTML and JSON for review"]
  end
  A -->|"Agent events · TCP 1514"| W
  W -->|"Alert JSON · HTTPS 5690"| R
  classDef zone fill:#160c2b,stroke:#ab74ed,color:#f3e8ff
  classDef detect fill:#311762,stroke:#c084fc,color:#fff
  classDef result fill:#102440,stroke:#38bdf8,color:#e0f2fe
  class D,F,A,R,N,Q zone
  class W detect
  class C result
```

The live run used two SSH forwards on the ASUS. A local forward carried the agent connection to the Wazuh VM. A reverse forward carried the integration's HTTPS request back to the paired Lenovo receiver. The [deployment notes](03-automation/#how-the-two-computer-run-worked) explain both directions.

</details>

<img src="assets/energy-divider.svg" width="100%" alt="">

<a name="source"></a>
<p align="center">
  <img src="assets/code.webp" width="100%" alt="Source code — Follow the implementation in three parts">
</p>

### I · [Network segmentation](01-network/)

I separated ADMIN, USERS and DMZ in VMware and used pfSense to control which connections each zone could initiate. Users could load the DMZ website over HTTPS. Only ADMIN could open an SSH session to the server. The [Compose service](01-network/dmz01/compose.yaml) and [Nginx configuration](01-network/dmz01/nginx.conf) expose the web logs to the host for collection.

### II · [Collection and detection](02-wazuh/)

The [rsyslog receiver](02-wazuh/admin01/30-trace-pfsense.conf) writes firewall events to `/var/log/trace-pfsense.log`. The [agent input](02-wazuh/admin01/wazuh-localfile.xml) sends those events to Wazuh. On `soc01`, the pfSense decoder extracts the connection details. [Rule 100110](02-wazuh/soc01/trace-pfsense-rules.xml) builds on rule `87701` to identify the specific blocked path from the DMZ to the firewall's ADMIN address.

I also checked [Nginx access and error logs](02-wazuh/dmz01/wazuh-localfile.xml) with a missing page (HTTP 404) and a forbidden directory (HTTP 403). Those detections stay in Wazuh. Only rule `100110` triggers the live review workflow.

### III · [Local AI and analyst review](03-automation/)

| Component | What it does |
| --- | --- |
| [Python integration](03-automation/live/wazuh/custom-trace-soc) | Sends the selected alert over HTTPS and checks the receiver certificate. |
| [Node.js receiver](03-automation/live/intake.mjs) | Checks the sender and token, queues the alert and uses the manager name and alert ID to detect repeat deliveries. |
| [n8n workflow](03-automation/trace-soc-workflow.json) | Validates the evidence, calls local `qwen3:4b` and checks the draft. Missing evidence or an inconsistent answer routes the case to manual review. |
| [Case writer](03-automation/run-case.mjs) | Puts the evidence beside the AI note in HTML, retains the original log and writes the JSON result. |

A valid draft ends at `awaiting_analyst_review`. The analyst decides whether to investigate further. The workflow has no action that changes firewall policy or closes an incident.

<img src="assets/energy-divider.svg" width="100%" alt="">

<a name="replay"></a>
<p align="center">
  <img src="assets/replay.webp" width="100%" alt="Quick start on Windows — Replay the case locally">
</p>

The recording used a live firewall event on two computers. You can try the review stage on **one Windows computer** with the [synthetic alert](03-automation/firewall-alert.json) `example-100110-001`.

1. Install Node.js 24 with npm and Ollama for Windows. Start Ollama and run `ollama pull qwen3:4b` in Command Prompt.
2. In [`03-automation`](03-automation/), double-click `01 Start TRACE.cmd`. Leave the window open while it installs n8n, imports the workflow and publishes the local webhook.
3. Open `http://127.0.0.1:5688`, complete local setup if prompted and open **TRACE-SOC | Local alert review (example)**.
4. Double-click `02 Run firewall case.cmd`. Check **Executions** in n8n, then open the **HTML** and **JSON** files in `03-automation/cases/`.

See the [replay guide](03-automation/#replay-on-one-windows-computer) for the difference between running the launcher and using the editor's manual trigger. The repository includes example configurations reconstructed from the lab. Credentials and generated cases stay on the lab machines.

<img src="assets/energy-divider.svg" width="100%" alt="">

<p align="center">
  <a href="#top">↑ Back to the case</a> &nbsp; ◈ &nbsp;
  <a href="https://github.com/abdurrahmenNeji">Abdurrahmen Neji</a> &nbsp; ◈ &nbsp;
  <a href="https://www.linkedin.com/in/neji-abdurrahmen/">LinkedIn</a>
</p>
