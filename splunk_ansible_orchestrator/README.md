# Continuous Network Compliance with Splunk, Event-Driven Ansible and Automation Orchestrator

📺 **Demo video:** [https://youtu.be/uFuMH9-8edI](https://youtu.be/uFuMH9-8edI?si=vG4RX5XBWCw-GfKu)

This demo closes the loop between **observability** and **automation** for network
devices. When someone changes the configuration of a Cisco IOS-XE switch at the CLI,
Splunk sees the change in syslog, Event-Driven Ansible (EDA) reacts to it, an Ansible
Automation Orchestrator (AO) workflow runs a compliance job, and any drift from the
approved baseline is remediated automatically. The whole thing is recorded in a
ServiceNow incident that is opened, resolved and closed without anyone touching it.

## How it works

```
 engineer types a command on a Catalyst switch
        │   %PARSER-5-CFGLOG_LOGGEDCMD  (archive / log config / notify syslog)
        ▼
 Splunk  ── index cisco_ios ── saved search "Cisco IOS - CLI configuration change" (every minute)
        │   Event-Driven Ansible Add-on for Splunk (webhook)
        ▼
 AAP event stream "Splunk config change"
        ▼
 EDA rulebook  rulebooks/splunk_compliance.yml
        │   run_job_template
        ▼
 Job template "EDA | Trigger AO Workflow"   playbooks/trigger_ao_workflow.yml
        │   OAuth token + POST to AO EDA trigger
        ▼
 AO workflow "EDA | Splunk | Network Compliance"
        ▼
 Job template "EDA | Continuous Compliance"  playbooks/compliance_check.yml
        │   runs the matching compliance roles (ntp / logging / snmp / stig-ios)
        ▼
 Device remediated  +  one ServiceNow incident opened → resolved → closed
```

1. **Detect** – Each switch logs every CLI command it receives (with the user) to Splunk
   over UDP syslog.
2. **Alert** – A Splunk saved search runs once a minute over the previous minute and
   sends every matching change to the AAP event stream as a single webhook.
3. **Decide** – The EDA rulebook checks that the event really is a Splunk alert, turns
   the logged commands into a `config` dictionary, works out the affected hosts
   (`_group`), and launches a job template that hands the event to AO.
4. **Filter** – Before AO is called, the trigger playbook checks whether any compliance
   role covers the change. Unrelated changes (for example, a reload replaying the startup
   config) are logged and dropped, so the workflow does not run for nothing.
5. **Orchestrate** – AO runs its published workflow, which launches the compliance job
   template against only the devices that changed.
6. **Remediate and record** – The compliance playbook runs the matching roles. Each role
   enforces its baseline with `state: replaced` and records what it changed. At the end
   the playbook raises **one** ServiceNow incident for the whole job, with the
   before-state and the remediation commands, then resolves and closes it.

## Repository layout

| Path | What it does |
|------|--------------|
| [`rulebooks/splunk_compliance.yml`](rulebooks/splunk_compliance.yml) | EDA rulebook. Receives the Splunk webhook through an AAP event stream, prints it, builds `ao_payload` (`config`, `_group`, search name, SID) and launches **EDA \| Trigger AO Workflow**. A second rule prints any other event that reaches the stream, which helps while you wire things up. |
| [`playbooks/trigger_ao_workflow.yml`](playbooks/trigger_ao_workflow.yml) | Checks whether any compliance role applies, then gets an AO service account token (client credentials) and POSTs the payload to the AO workflow's EDA trigger webhook. |
| [`playbooks/compliance_check.yml`](playbooks/compliance_check.yml) | The compliance job. Runs each matching role against `_group`, then opens, resolves and closes a single ServiceNow incident that covers every host and area remediated. |
| [`playbooks/tasks/compliance_tags.yml`](playbooks/tasks/compliance_tags.yml) | Shared logic that maps logged CLI commands to compliance roles (`ntp`, `logging`, `snmp`, `stig-ios`). STIG matching is built from the `stig-ios` role's own vars, so adding a rule there is picked up automatically. |
| [`roles/ntp`](roles/ntp), [`roles/logging`](roles/logging), [`roles/snmp`](roles/snmp) | Baseline roles that use the `cisco.ios` resource modules with `state: replaced` and record findings in `compliance_findings`. |
| [`roles/stig-ios`](roles/stig-ios) | DISA STIG enforcement for Cisco IOS-XE (Router NDM/RTR STIG V2R1), with the XCCDF benchmarks and a `stig_xml` callback plugin that writes results as XCCDF XML. |
| [`roles/other`](roles/other) | Fallback. Reports changes that no compliance rule covers, without enforcing anything. |
| [`servicenow/snow_open.yml`](servicenow/snow_open.yml), [`servicenow/snow_close.yml`](servicenow/snow_close.yml) | Standalone playbooks to open and close a ServiceNow incident, for use as separate workflow nodes. The incident number is passed between nodes with `set_stats`. |
| [`splunk/`](splunk/) | Splunk Enterprise in Docker Compose plus the playbooks that build the rest of the pipeline. See [splunk/README.md](splunk/README.md). |

### Splunk setup

| File | What it does |
|------|--------------|
| [`splunk/compose.yaml`](splunk/compose.yaml) | Single Splunk Enterprise 10.6 container. Host ports are moved into the 18xxx range, and UDP 1544 is published for switch syslog. |
| [`splunk/setup_splunk.yml`](splunk/setup_splunk.yml) | Builds the pipeline from end to end: the `cisco_ios` index, the UDP input, the index-time transform that sets the host name, switch syslog and CLI change logging, the saved search alert, the EDA add-on, and the AAP event stream, credential, decision environment and rulebook activation. It is idempotent and checks that events from every switch actually arrive. |
| [`splunk/setup_splunk_device.yml`](splunk/setup_splunk_device.yml) | Brings switches back in after a `containerlab redeploy`. It applies the compliance baseline and change logging, saves the config, and waits for Splunk to receive a test event from each switch. |

## Prerequisites

- **Red Hat Ansible Automation Platform** 2.5+ with Event-Driven Ansible and an event
  stream (the rulebook's `ansible.eda.webhook` source is a placeholder that the event
  stream replaces when the activation runs)
- **Ansible Automation Orchestrator**, with a workflow that has an EDA trigger and a node
  running the **EDA | Continuous Compliance** job template, plus a service account
  client credential that the trigger authorizes
- **Splunk Enterprise** with the *Event-Driven Ansible Add-on for Splunk*
- **ServiceNow** instance (a developer instance works)
- Cisco IOS-XE devices, such as Catalyst 9000v in containerlab
- Collections: `cisco.ios`, `ansible.eda`, `servicenow.itsm`, `ansible.controller`

## AAP objects

| Object | Name | Notes |
|--------|------|-------|
| Event stream | `Splunk config change` | Basic auth. Splunk posts to it. |
| Rulebook activation | `Splunk compliance` | Runs `splunk_compliance.yml`. Source `splunk_config_change` is mapped to the event stream. |
| Job template | `EDA \| Trigger AO Workflow` | Runs `trigger_ao_workflow.yml`. Needs an **AO webhook caller** credential that supplies `ao_url`, `ao_client_id` and `ao_client_secret`. |
| Job template | `EDA \| Continuous Compliance` | Runs `compliance_check.yml`. Needs a machine credential for the switches and a ServiceNow credential that supplies `SN_HOST`, `SN_USERNAME` and `SN_PASSWORD`. |
| Job template | `Network \| setup splunk` | Runs `splunk/setup_splunk.yml`. Needs credentials for the network devices, Splunk and AAP. |
| Job template | `Splunk \| Setup Devices` | Runs `splunk/setup_splunk_device.yml`. |

> **Note:** `ao_webhook_path` in the rulebook is the path of the AO trigger node
> ("Splunk to EDA"). It changes if the trigger is deleted and re-added, so update the
> rulebook if that happens. AO only runs the **published** version of a workflow, and only
> while it is enabled. A `404` from the trigger usually means the workflow is unpublished
> or disabled.

> **Rulebook location:** EDA only imports rulebooks from `extensions/eda/rulebooks` or
> `rulebooks` at the **root** of the project repository. When you load this demo into
> AAP, use this folder (or a copy of it) as the project root.

## Running the demo

1. Start Splunk: `cd splunk && docker compose up -d` (create `splunk/.env` first; see
   [splunk/README.md](splunk/README.md)).
2. Run **Network | setup splunk** to build the Splunk inputs, switch logging, alert, EDA
   add-on, event stream and activation.
3. Create the AO workflow, its EDA trigger and the two EDA job templates, then put the
   trigger's webhook path into `rulebooks/splunk_compliance.yml`.
4. Introduce drift on a switch, for example:
   ```
   conf t
    ntp server 10.1.1.1
    snmp-server community public RO
    ip http server
   end
   ```
5. Within about a minute, you should see the alert in Splunk, the event in the activation
   log, the AO workflow execution, and the compliance job reverting each change. A
   ServiceNow incident is opened, resolved and closed with the before and after config.

## Design notes and gotchas

- **One incident per job.** Roles don't open tickets themselves. They append to
  `compliance_findings`, and the playbook gathers these from all hosts so each run
  produces one incident.
- **`results` is a list or a dict.** The Splunk add-on sends a bare dict when only one row
  matched, so the rulebook handles both forms.
- **Host name case.** Splunk reports the IOS hostname (`Leaf1`), while the inventory uses
  `leaf1`, so `_group` is lowercased.
- **No remediation loops.** The logging baseline includes the Splunk syslog host, and its
  trap level is pinned to `informational`, so a compliance run never cuts the switch off
  from Splunk. The SNMP role skips SNMPv3 users whose visible settings already match,
  because IOS never shows their secrets. Without that, the role would re-send the user on
  every run and trigger compliance again.
- **Why a job template sits between EDA and AO.** Calling AO takes two requests (token,
  then trigger), and a rulebook activation does not have the project files on disk, so
  one rulebook action can't make both calls.
