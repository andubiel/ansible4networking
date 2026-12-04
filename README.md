# Ansible4Networking

A community-driven repository of demos, labs, and playbooks from the [Ansible4Networking](https://www.meetup.com/ansible4networking/) meetup group — focused on **network automation with Ansible**.

## What is Ansible4Networking?

Ansible4Networking is a free, open community dedicated to helping network engineers adopt automation using [Red Hat Ansible Automation Platform](https://www.ansible.com/). Founded and organized by [Tony Dubiel](https://www.linkedin.com/in/dubielcoding/) — Principal Specialist Solution Architect at Red Hat and triple CCIE #10844 — the group brings together network professionals through monthly online meetups, study groups, hands-on labs, and live demos.

Each meetup session features a speaker in the first half and a live demo in the second half, with all recordings available on [YouTube](https://www.youtube.com/@ansible4networking).

## Topics Covered 

- **[IOS Upgrades](network_upgrade_as_code/README.md)** — automating Cisco IOS upgrades with Ansible
- **[ZTNA with Ansible](ztna/README.md)** — automating Zero Trust Network Accesswith Ansible (webinar Sept 9th)
- **[Protect the Network with PSIRT API and Ansible](psirt_api_ansible/README.md)** — The PSIRT openVuln API and Ansible Automation
- **[Introduction to Ansible Automation Orchestrator and MCP for Networking](automation_orchestrator__mcp/README.md)** — Ansible Automation Orchestrator and MCP for network automation (meetup Oct 29th, 2026, [recording](https://youtu.be/-zheXw8zsy8?si=DnmVZjlp7Y4BF4zm))
- **[Shared VLANs with Private VLANs, VRF-Lite and 802.1Q](shared_vlans/README.md)** — isolating endpoints on a single shared subnet using PVLANs, VRF-Lite and trunking on Catalyst 9000v, deployed in containerlab from an AAP workflow that opens and closes a ServiceNow incident and rolls back on failure ([NX-OS variant](shared_vlans/shared_vlans_n9kv/README.md))
- **[Router PQC CBOM](cbom_router/README.md)** — builds a CycloneDX 1.6 Cryptographic Bill of Materials for Cisco IOS-XE c8000v routers and flags quantum-vulnerable crypto against CNSA 2.0 / NIST PQC timelines. Runs as an AAP workflow (discover → report → approval → remediate)
- **[Continuous Compliance with Splunk and Automation Orchestrator](splunk_ansible_orchestrator/README.md)** — Splunk detects CLI config changes on Cisco IOS-XE switches, Event-Driven Ansible triggers an Automation Orchestrator workflow, and drift from the NTP / logging / SNMP / STIG baseline is remediated automatically, with a ServiceNow incident opened and closed along the way ([recording](https://youtu.be/uFuMH9-8edI?si=vG4RX5XBWCw-GfKu))

## Featured Demos

| Demo | Description |
|------|-------------|
| [IOS Upgrades with Ansible](https://youtu.be/-6OAT8dZop8) | Automating Cisco IOS upgrades with Ansible |

## Community

- [Meetup Group](https://www.meetup.com/ansible4networking/) — 1,000+ members, monthly online sessions
- [YouTube Channel](https://www.youtube.com/@ansible4networking) — full meetup recordings and demo clips
- [LinkedIn Newsletter](https://www.linkedin.com/pulse/ansible4networking-newsletter-tony-dubiel) — monthly updates on network automation news and tutorials

Clone the repo and explore the demo directories:

```bash
git clone https://github.com/andubiel/ansible4networking.git
cd ansible4networking
```

Each demo contains its own README with setup instructions and prerequisites.

## License

See [LICENSE](LICENSE) for details.
