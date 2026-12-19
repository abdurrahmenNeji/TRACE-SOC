# Part III · Local AI-assisted alert review

## Replay on one Windows computer

1. Install Node.js 24 with npm and Ollama for Windows. Start Ollama and run `ollama pull qwen3:4b` in Command Prompt.
2. Use a free local port 5688. Double-click **01 Start TRACE.cmd** and leave the window open. On first use it installs the lab version of n8n (2.50.9), imports the workflow and publishes the local webhook. Initial downloads require internet access.
3. Open [the local n8n editor](http://127.0.0.1:5688). Complete the local owner setup if prompted. Open **TRACE-SOC | Local alert review (example)**.
4. Double-click **02 Run firewall case.cmd**. It passes [the synthetic alert](firewall-alert.json) to the webhook. Look for the generated HTML and JSON under `cases/`. In the editor, **Executions** shows which nodes ran.

The sample ID is `example-100110-001`. The workflow also contains a manual trigger with a copy of the same sample. The command launcher writes the case files. Executing the manual trigger in the editor displays the workflow result there.

## What the workflow checks

| Input or result | Workflow outcome |
| --- | --- |
| A rule other than 100110 reaches the local workflow | `outside_scope` |
| Required evidence is missing or the blocked flow differs from the lab rule | `manual_review` |
| The record fits the rule | Ollama receives selected evidence at `127.0.0.1:11434/api/generate` |
| The returned note fails the consistency checks | `manual_review` |
| The note passes | `awaiting_analyst_review` |

Qwen drafts an observation, describes what remains uncertain and suggests a check. JavaScript computes a search window five minutes on either side of the event. A human reviews the result and decides what to do.

## How the two-computer run worked

1. **Lenovo VMs to ASUS.** The Wazuh agent on `admin01` sent the pfSense record through TCP 1514. An SSH local forward on ASUS Windows relayed this connection to the Wazuh VM.
2. **ASUS to Lenovo.** On `soc01`, the [Python integration](live/wazuh/custom-trace-soc) selected rule 100110. An SSH reverse forward carried its HTTPS connection to the Lenovo receiver on TCP 5690. The sender checked the receiver certificate and supplied the pairing token.
3. **Lenovo Windows.** The [receiver](live/intake.mjs) checked the peer, token and alert. It queued the JSON before acknowledging receipt and used the manager and alert ID to detect duplicates. Its worker called the n8n webhook on loopback port 5688 and saved the analyst case.

The live scripts assume an existing lab. [Pairing](live/pair.mjs) generates deployment-specific credentials using OpenSSL from Git for Windows. The [firewall helper](live/Allow-TraceIntake.ps1) adjusts access for the paired addresses. The [installer](live/wazuh/install-on-soc01.py) runs on the Wazuh VM with the privately transferred pairing files. Enabling the integration updates the manager configuration and restarts Wazuh. The sample replay only needs steps 1–4 above.

This copy keeps local runtime state under `%LOCALAPPDATA%\TRACE-SOC-Example\part3`. The optional live launcher writes cases under `Desktop\TRACE-SOC Example Drafts`. Keep generated keys, the pairing bundle, n8n data and analyst cases on the lab machines.
