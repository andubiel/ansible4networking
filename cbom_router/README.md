# Router PQC CBOM: CycloneDX Cryptographic Bill of Materials for Cisco IOS-XE (c8000v)

📺 **Demo video:** [https://youtu.be/qODwHKI-qHk](https://youtu.be/qODwHKI-qHk)

This demo builds a **Cryptographic Bill of Materials (CBOM)** for Cisco IOS-XE routers (Catalyst
8000V), flags **quantum-vulnerable** cryptography, and fixes what can safely be fixed in
configuration today. It runs as an **Ansible Automation Platform workflow** with a human
approval step before any change.

| Stage | Role | What it does |
|---|---|---|
| **Discover** | `cbom_discover` | Pulls the cryptographic configuration your STIG checks already target (`cisco.ios.ios_command`), or reads output you already collected |
| **Report** | `cbom_report` | Maps it to **CycloneDX 1.6 (ECMA-424)** JSON, sorting each entry into algorithm, key, protocol or certificate. Tags quantum risk against **CNSA 2.0 / NIST PQC**, writes a remediation plan and publishes to Gitea |
| **Validate (pre)** | `pqc_validate` | Checks the IPsec VPN between the routers is up and passing traffic before anyone approves a change |
| *Approval* | AAP approval node | A person reviews the report and plan |
| **Remediate** | `cbom_remediate` | Applies only the approved automatic actions, with a rollback point, including moving the VPN to **hybrid ML-KEM IKEv2**. Verifies the result by re-discovering and publishes a post-remediation CBOM |
| **Validate (post)** | `pqc_validate` | Checks the VPN came back up and now uses the hybrid ML-KEM proposal |

---

## 1. Workflow

```mermaid
flowchart LR
    D["CBOM-Discover<br/>show commands → structured inventory"] -->|success<br/>artifact: cbom_discovery| R["CBOM-Report<br/>CycloneDX 1.6 + quantum risk + plan<br/>→ Gitea reports/initial/"]
    R -->|success<br/>artifacts: cbom_remediation_plan, cbom_summary| V1["pqc_validate_pre<br/>VPN up + passing traffic"]
    V1 -->|success| A{{"CBOM-Approval"}}
    A -->|approved| M["CBOM-Remediate<br/>rollback point → apply → verify<br/>→ Gitea reports/post-remediation/"]
    M -->|success| V2["pqc_validate_post<br/>VPN up + hybrid ML-KEM"]
```

Both validate nodes run the **PQC-Validate** job template (`pqc_validate.yml`); the node's
`extra_data` sets `pqc_validate_stage` to `pre` or `post`. If the VPN is down before the change,
the workflow stops before the approval step.

Data moves between nodes as AAP workflow artifacts (`set_stats`). The remediate node applies the
plan that was **approved**: it doesn't re-plan on its own unless you run it outside the workflow.

## 2. Files

```
cbom_router/
├── discover.yml / report.yml / remediate.yml   # one playbook per workflow node
├── pqc_validate.yml            # VPN connectivity test (pqc_validate_pre / pqc_validate_post nodes)
├── site.yml                    # CLI: discover + report in one run (only change: type 0 users → scrypt)
├── setup.yml                   # controller-as-code: 3 job templates + CBOM-PQC-Workflow
├── inventory.yml               # example inventory (group "pqc_routers" under "cisco"), no passwords
├── group_vars/all/cbom.yml     # target policy + which actions are automatic
├── filter_plugins/cbom.py      # parser, algorithm registry, CycloneDX builder, planner
├── roles/
│   ├── cbom_discover/          # collect (live or from files) → cbom_host fact → set_stats
│   ├── cbom_report/            # <host>.cdx.json, <host>.plan.json, summary.md → Gitea
│   ├── cbom_remediate/         # rollback point, RSA key, ios_config, PQC VPN migration, verify
│   └── pqc_validate/           # IKEv2 SA, ping through the tunnel, ESP counters, ML-KEM check
└── tests/
    ├── inventory.yml           # offline inventory
    └── fixtures/
        ├── rtr1/               # sample c8000v show output (deliberately weak config)
        └── pqc_rtr1, pqc_rtr2/ # the pqc/ lab routers (classical VPN from their startup configs)
```

## 3. Discover: what is collected

| Command | Crypto it exposes | STIG area |
|---|---|---|
| `show running-config` | `ip ssh server algorithm`, IKEv2 proposals/profiles/keyrings (incl. PPK), ISAKMP policies, IPsec transform-sets, `ip http`, NTP keys, key chains, password/secret types, trustpoints, SNMP communities | NDM: SSH, management plane, passwords, NTP auth; RTR: routing auth, VPN |
| `show ip ssh` | Effective SSH version, KEX, host key, cipher, MAC, user public-key algorithms, host key modulus | NDM: SSH FIPS algorithms |
| `show crypto key mypubkey rsa` / `ec` | Key pairs, sizes, creation dates (size is taken from the DER length when not printed) | NDM: key strength |
| `show crypto pki certificates verbose` | Certificates: subject, issuer, validity, key algorithm/size, signature algorithm | NDM: PKI |
| `show ip http server secure status` | HTTPS TLS versions, cipher suites, ECDHE curve, trustpoint | NDM: HTTPS management |
| `show snmp user` | SNMPv3 auth/privacy protocols (users aren't in running-config) | NDM: SNMPv3 |
| `show crypto ikev2 proposal` | Contents of the IOS **default** IKEv2 proposal when no IKEv2 policy is configured | VPN |
| `show version` | Model, IOS-XE version, serial for the CBOM `metadata.component` | — |

Commands that fail or aren't supported come back empty and are listed in the job output. To add
commands your STIG audit already runs, edit `cbom_discover_commands` in
`roles/cbom_discover/defaults/main.yml`.

Only the **type** of each secret is recorded (e.g. `enable secret 5` becomes MD5-crypt).
Hashes, key strings and community strings are never copied into the inventory or the CBOM.

### The one change discovery makes: plaintext users get an scrypt secret

Before collecting, discovery re-creates every local user that has a plaintext `password 0` (such
as the `admin` user containerlab's c8000v bootstrap creates) with an scrypt (type 9) secret and the
**same password**, read from the running config. Nothing is logged. IOS won't add a secret to a
user that has a password (`Can not have both a user password and a user secret`), and
`no username` asks `[confirm]`. So each user is removed and re-created by a small module
(`roles/cbom_discover/library/cbom_recreate_user.py`) in one config session, answering the prompt.
Separate `cli_command` tasks can't do this, because `network_cli` sends `end` before every task:

```
configure terminal
no username admin                    ! answers [confirm] with y
username admin privilege 15 algorithm-type scrypt secret <same password>
end
```

The result has to show `secret 9`, then the config is saved. If the re-create fails, the original
line is restored in the same session and discovery carries on with a masked warning. Afterwards
discovery logs in again, which proves the new secret works. If that login fails, the job stops: fix
the user from the console.

Set `cbom_discover_fix_user_secrets: false` to only report. The re-discovery in remediate never
makes this change. Type 7 and enable/line passwords aren't changed (manual items in the plan).

### Reuse existing STIG/audit output

If you already collect this output (for example in a STIG pipeline), point `cbom_raw_dir` at it
and no router connection is made:

```
<cbom_raw_dir>/<inventory_hostname>/show_running-config.txt
<cbom_raw_dir>/<inventory_hostname>/show_ip_ssh.txt
...                                   (command with spaces → underscores)
```

`-e cbom_save_raw=true` writes live output in the same layout under `/tmp/cbom_reports/raw/`.

## 4. Report: CycloneDX 1.6 mapping

One CBOM per router (`<host>.cdx.json`, `specVersion: "1.6"`), with the router as the
`metadata.component` (`type: device`). Every entry is a `cryptographic-asset`:

| `assetType` | Built from | Key fields |
|---|---|---|
| `algorithm` | Every algorithm referenced anywhere (deduplicated) | `primitive`, `parameterSetIdentifier`, `curve`, `mode`, `cryptoFunctions`, `classicalSecurityLevel`, `nistQuantumSecurityLevel`, `oid` |
| `protocol` | SSH, TLS (one component per enabled version), each IKEv2 proposal (`ikev2TransformTypes` encr/prf/integ/ke), IKEv2 profiles, ISAKMP policies, IPsec transform-sets, SNMP, NTP, key chains | `type` (`ssh`/`tls`/`ike`/`ipsec`/`other`), `version`, `cipherSuites`, `cryptoRefArray` |
| `related-crypto-material` | RSA/EC key pairs, certificate public keys, local secrets | `type` (`public-key`/`password`), `size`, `creationDate`, `algorithmRef` |
| `certificate` | Every certificate | `subjectName`, `issuerName`, `notValidBefore/After`, `signatureAlgorithmRef`, `subjectPublicKeyRef` |

`dependencies` link router → protocols/keys/certificates → algorithms. Output is checked against
the official `bom-1.6.schema.json` (0 errors on the test fixture). To check your own:

```bash
cyclonedx validate --input-file /tmp/cbom_reports/initial/rtr1.cdx.json --input-version v1_6
```

### Quantum-risk tagging

Each algorithm gets `nistQuantumSecurityLevel` (0 = broken by a quantum computer) plus these
`properties`:

| Property | Values |
|---|---|
| `cbom-router:risk` | `critical` classically weak today (DES/3DES, MD5, SHA-1, RSA/DH < 2048, type 5/7 secrets, cleartext) · `high` **quantum-vulnerable asymmetric** (RSA, DSA, ECDSA, ECDH, classic DH, X25519/Ed25519) · `medium` below the baseline's strength (CNSA 2.0: AES-128/192, SHA-256, ML-KEM-512/768; NIST IR 8547: SHA-224, ML-KEM-512) · `low` aligned with the baseline |
| `cbom-router:quantum-vulnerable` | `true` for Shor-breakable algorithms |
| `cbom-router:quantum-threat` | `shor`, `grover`, `classical-weak`, `none` |
| `cbom-router:cnsa2` | `approved`, `transitional (CNSA 1.0)` (RSA ≥ 3072, P-384, DH ≥ 3072), `not-approved` (always CNSA 2.0, whatever the baseline) |
| `cbom-router:baseline` / `compliance` | The scoring baseline, and the status under it, e.g. `deprecated after 2030, disallowed after 2035` |
| `cbom-router:target-date` / `target-date-basis` | When the baseline expects it fixed (`now`, a year, `review`), and why |
| `cbom-router:recommended-replacement` | e.g. `ML-KEM-1024 (FIPS 203)`, `ML-DSA-87 (FIPS 204)`, `AES-256-GCM` |
| `cbom-router:used-in` | Where it is used, e.g. `SSH kex [key-exchange]`, `IKEv2 proposal PROP-LEGACY [ke (group 14)]` |

#### Scoring baseline and target dates

`cbom_policy.baseline` in `group_vars/all/cbom.yml` chooses the policy findings are judged against.
The CNSA 2.0 status is reported either way, so you can see both.

| Finding | `cnsa2` (default) | `nist-ir-8547` |
|---|---|---|
| Classically weak (SHA-1, 3DES, RSA < 2048, cleartext) | critical, `now` | critical, `now` |
| Quantum-vulnerable at 112-bit (RSA-2048, DH-2048) | high, `2030` | high, `2030` (disallowed 2035) |
| Other quantum-vulnerable (RSA-3072+, P-256/P-384) | high, `2030` | high, `2035` |
| AES-128, SHA-256 | medium, `now` (CNSA 1.0 already requires AES-256/SHA-384) | not a finding |
| SHA-224 | medium, `now` | medium, `2030` |
| ML-KEM-768 (alone or hybrid) | medium, `2030` | not a finding |
| ML-KEM-512 | medium, `2030` | medium, `review` |
| Unrecognised algorithm | medium, `review` | medium, `review` |

CNSA 2.0 dates: new NSS acquisitions compliant from 1 January 2027; networking equipment and firmware
signing CNSA 2.0-only by 2030; operating systems, web/cloud and traditional IT by 2033. NIST IR 8547
(draft): 112-bit quantum-vulnerable algorithms deprecated after 2030, all of them disallowed after 2035.

Each finding in `<host>.plan.json` and `summary.md` carries `target_date` and `target_date_basis`.
Plan actions that wait on the vendor (`vendor`, `firmware/hardware`, such as `pqc-platform`) get the
date for quantum-vulnerable crypto on network equipment. The summary shows the router's
**next target**. Override any category with `cbom_policy.deadlines`, for example to plan against your
own refresh cycle:

```yaml
cbom_policy:
  baseline: nist-ir-8547
  deadlines:
    quantum_vulnerable: "2033"   # categories: classical_weak, below_baseline, kem_below_baseline,
                                 # quantum_vulnerable_112, quantum_vulnerable, unknown
```

The baseline only changes scoring. Remediation still renders what the rest of `cbom_policy` asks for
(AES-256, `pqc_vpn.pqc`, ...). With `nist-ir-8547` you may want `pqc_vpn.pqc: mlkem768`. With either
baseline, IPsec transform-sets and SNMPv3 users are only changed when they are a finding.

Each router also gets a **priority** to help order refreshes and upgrades:

- **P1**: classically weak crypto is present; fix now.
- **P2**: quantum-vulnerable key exchange protects data in transit (SSH/TLS/IKE). That traffic
  is exposed to *harvest now, decrypt later*.
- **P3**: only quantum-vulnerable signatures remain.
- **P4**: monitor.

Report outputs (also pushed to Gitea under `cbom_router/reports/<stage>/`):

- `<host>.cdx.json`: the CBOM
- `<host>.plan.json`: summary, findings and remediation plan
- `summary.md`: fleet table, findings, and the plan with exact commands (what the approver reads)

## 5. Remediate: what can change

The plan sorts every action by remediation path. Only `config` actions with their toggle
enabled run automatically after approval:

| Action | Path | Automatic? | Toggle |
|---|---|---|---|
| New RSA-4096 SSH host key + `ip ssh rsa keypair-name` | config | yes | `cbom_remediate_ssh_rsa_key` |
| `ip ssh server algorithm encryption/mac/kex/hostkey/publickey` → AES-256, HMAC-SHA2-512, ECDH P-384 only, rsa-sha2-*, user keys ECDSA P-384 / rsa-sha2-512 | config | yes | `cbom_remediate_ssh_algorithms` |
| Delete RSA keys that neither SSH nor any trustpoint uses (`crypto key zeroize rsa`) | config | yes (can't be undone) | `cbom_remediate_unused_keys` |
| `no ip http server`; `ip http tls-version TLSv1.2`; `ip http secure-ciphersuite …` | config | yes | `cbom_remediate_http` |
| IKEv2 proposal → AES-256, SHA-384/512, group 20/21 | peer-coordinated | off by default (survey) | `cbom_remediate_ike` |
| IPsec transform-set → `esp-gcm 256` | peer-coordinated | off by default (survey) | `cbom_remediate_ipsec` |
| **Move the IPsec VPN to hybrid post-quantum IKEv2** (`pqc-vpn`, see below) | peer-coordinated | **yes** (survey, default on) | `cbom_remediate_pqc_vpn` |
| RFC 8784 **IKEv2 PPK** (post-quantum preshared keys), IKEv1 → IKEv2 | peer-coordinated | no, suggested commands only | — |
| SNMPv3 SHA-2/AES-256, NTP hmac-sha2-256, key chain HMAC-SHA-256, scrypt secrets, certificate re-enrollment | manual | no, needs secrets or neighbours | — |
| Cisco's built-in trust anchors (e.g. `SLA-TrustPoint`, the Cisco Licensing Root CA) | vendor | no: can't be re-enrolled, Cisco replaces them in software updates | — |
| Quantum-vulnerable asymmetric crypto that config can't remove | **firmware/hardware** | no; feeds upgrade/refresh planning | — |

Remediate steps for each router:

1. Writes a rollback copy of the running config to `bootflash:cbom-pre-remediate.cfg`.
2. Generates the new RSA key, skipping this if the label already exists, so re-runs are safe.
3. Applies the config with `ios_config`, then saves it if anything changed.
4. On any failure, runs `configure replace bootflash:cbom-pre-remediate.cfg force` and fails the job.
5. Migrates the VPN (`pqc-vpn`) in its own step, with its own rollback point.
6. Last, deletes unused RSA keys, but only those `show ip ssh` confirms SSH isn't using. Keys aren't
   part of the config, so `configure replace` can't bring them back.
7. Re-runs discovery, shows the before/after finding counts, and explains any applied action that
   is still flagged (`cbom_remediate_strict: true` fails instead).
8. Publishes a post-remediation CBOM to `cbom_router/reports/post-remediation/`.

Local user passwords stored as type 7 are left manual (type 0 is fixed by discovery, see section 3). IOS rejects adding a
`secret` while the password exists (`Can not have both a user password and a user secret`), so
the user has to be removed and re-created, which is risky to automate over the login being
changed. In the `pqc/` lab, discovery re-creates the bootstrap's plaintext `admin` user with an scrypt secret.

Even with every automatic action applied, `high` findings remain. Every RSA, ECDSA, Ed25519, ECDH
and DH algorithm is rated `high` because Shor's algorithm breaks it, and IOS-XE has no ML-DSA or
ML-KEM for SSH, certificates or host keys. Remediation moves them to the strongest classical
options (CNSA 1.0) and the firmware/hardware action tracks the rest. On the `pqc/` lab this means
about 8 `high` findings after remediation instead of 18.

> ⚠️ Restricting SSH kex to P-384 and user keys to ECDSA P-384 / rsa-sha2-512 can lock out older
> SSH clients. AAP logs in with a password over ansible-pylibssh/paramiko, which support
> `ecdh-sha2-nistp384`. Check the keywords with `ip ssh server algorithm kex ?` and
> `ip ssh server algorithm publickey ?` on your release before enabling.

Run the remediate job template with job type **Check** to preview the changes (`diff_mode` is on).

### Post-quantum VPN migration (`pqc-vpn`)

When a router has an IPsec tunnel (`tunnel protection ipsec profile`) whose IKEv2 policies offer any
proposal without ML-KEM, the plan gets one `pqc-vpn` action. It's built from the router's own
config: the tunnel interfaces, their destinations, and the profile → transform-set → IKEv2 profile →
keyring chain. For the `pqc/` lab it produces (R1 side):

```
crypto ikev2 keyring PQC-KEYS
 peer R2
  address 10.0.0.2
  pre-shared-key local __PQC_PSK__
  pre-shared-key remote __PQC_PSK__
crypto ikev2 fragmentation mtu 1200
crypto ikev2 proposal PQC-PROP
 encryption aes-cbc-256
 integrity sha512
 group 20
 pqc mlkem1024
crypto ikev2 profile PQC-PROF
 match identity remote address 10.0.0.2 255.255.255.255
 authentication remote pre-share
 authentication local pre-share
 keyring local PQC-KEYS
crypto ipsec transform-set PQC-TS esp-gcm 256
 mode tunnel
crypto ipsec profile PQC-IPSEC-PROF
 set transform-set PQC-TS
 set ikev2-profile PQC-PROF
 set pfs
crypto ikev2 policy PQC-POL
 match fvrf any
 proposal PQC-PROP
interface Tunnel0
 no tunnel protection ipsec profile LEGACY-IPSEC-PROF
 tunnel protection ipsec profile PQC-IPSEC-PROF
no crypto ikev2 policy LEGACY-POL
no crypto ipsec profile LEGACY-IPSEC-PROF
no crypto ipsec transform-set LEGACY-TS
no crypto ikev2 profile LEGACY-PROF
no crypto ikev2 keyring LEGACY-KEYS
no crypto ikev2 proposal LEGACY-PROP
! then re-key the tunnels: clear crypto session
```

- Names, algorithms, PFS and the IKE fragmentation MTU are set in `cbom_policy.pqc_vpn`
  (`group_vars/all/cbom.yml`). The default KEM is `pqc: mlkem1024`, which CNSA 2.0 requires. `pqc_optional: true` renders
  `pqc mlkem1024 optional` (classical fallback), which the CBOM still flags.
- A tunnel counts as done only when every proposal its IKEv2 policies offer uses exactly the
  policy's KEM, with PQC mandatory. A tunnel already on another ML-KEM (for example ML-KEM-768) is
  migrated too: an existing `PQC-PROP` gets `no pqc` and then `pqc mlkem1024`, and other proposals'
  policies are removed like the classical ones.
- The classical IKEv2 policies are removed so IKE can't fall back to them, along with the replaced
  objects that nothing else references (`remove_legacy`). If the router has crypto maps, the
  policies are kept, because those VPNs aren't migrated.
- The plan, reports and workflow artifacts only contain the token `__PQC_PSK__`. The key comes
  from `cbom_pqc_vpn_psk` at apply time, and that task's output is hidden. The default
  (`LabPqcSecret123!`) is **lab-only**: in AAP, override it from a credential or vault.
- Both ends must change together. The workflow inventory has both routers, so they are changed in
  the same run. The tunnel is down from the first change until both have re-keyed.
- While `pqc-vpn` is automatic, the per-proposal IKE/IPsec hardening and PPK suggestions for the
  objects it replaces are left out of the plan. With `cbom_remediate_pqc_vpn=false` the migration
  is listed as a manual action and the other actions come back.
- In the CBOM, a proposal with `pqc` gets a hybrid key-exchange algorithm (for example
  `ECDH-P384+ML-KEM-1024`, risk `low`, quantum level 5) instead of a quantum-vulnerable DH group,
  and shows under **PQC mitigations**. ML-KEM-1024 is tagged CNSA 2.0 `approved`; ML-KEM-768 (level 3)
  is tagged `not-approved (CNSA 2.0 requires ML-KEM-1024)`.

### Validate: is the VPN working?

`pqc_validate.yml` reads each router's running config to find its IPsec tunnels and works out the
peer's tunnel address from the /30 or /31 subnet (override with `pqc_validate_peers`). Then, per
tunnel:

1. Sends a few pings to bring the tunnel up, then waits for `show crypto ikev2 sa` to show the
   peer as **READY** (`pqc_validate_retries` × `pqc_validate_delay`, default 12 × 10 s).
2. Pings the peer's tunnel address from the tunnel interface. At least 80 % must succeed
   (`pqc_validate_min_success`).
3. Checks `show crypto ipsec sa interface <tunnel>` shows packets **encrypted and decrypted**.
4. Reports the negotiated algorithms from `show crypto ikev2 sa detailed`.
5. `post` stage with the migration enabled: checks the tunnel's IKEv2 policies only offer
   proposals with ML-KEM. If not, it explains why, quoting `PQC Key Exchange` from
   `show crypto ikev2 proposal` (`none` means the platform has no IKEv2 PQC support), and passes.
   Set `pqc_validate_strict: true` (or `cbom_remediate_strict: true`) to fail instead. A VPN that is
   down fails at step 1-3 either way. Set `pqc_validate_require_sa_pqc: true` to also require an ML-KEM match
   (`pqc_validate_sa_pqc_regex`) in the SA output. It's off by default because that output's
   wording depends on the IOS-XE release; the match is always reported either way.

Results are passed on as `pqc_validation_pre` / `pqc_validation_post` workflow artifacts.

> ⚠️ **Read before enabling.** Changing SSH algorithms and the host key affects new SSH sessions,
> including the ones AAP opens. The defaults work with `ansible-pylibssh`/paramiko in current
> EEs. If your controller or other tools use `host_key_checking`, update known_hosts after the
> key changes. Cipher-suite and algorithm keywords vary by IOS-XE release: check them with `?`
> on your version and adjust `cbom_policy` in `group_vars/all/cbom.yml`.

### Which platforms support IKEv2 ML-KEM

`pqc-vpn` only results in a post-quantum VPN on hardware that supports IKEv2 ML-KEM, and newer
IOS-XE alone isn't enough. Cisco's
[IKEv2 PQC configuration guide](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m-pqc-ikev2.html)
says: *"Starting release Cisco IOS XE 26.1 and later, Post-Quantum Cryptography can be configured
only on the Cisco 8000 Series Secure Routers platforms in the autonomous mode."*

- **Cisco 8000 Series Secure Routers** (the newer 8200/8300/8400 Secure Router line, which has a
  crypto offload engine that handles PQC) on **IOS XE 26.1 or later**: supported. Cisco's
  [lab blog](https://blogs.cisco.com/developer/post-quantum-key-exchange-on-cisco-routers-ipsec-series-part-9)
  uses a C8235-G2 on IOS XE 26.2 with the Advantage license. The guide doesn't list exact models,
  so check yours with Cisco. The guide lists `mlkem512`, `mlkem768` and `mlkem1024`.
- **Catalyst 8000 Edge** (Catalyst 8300/8500 and the virtual **C8000V**, including the
  `cat8kv_pqc` image in `pqc/`): not on the list. The C8000V on 26.02.1 has the `pqc` command,
  but `pqc mlkem768` prints `Warning!! IKEv2 PQC is not supported on this platform.` and the line
  is dropped. `show crypto ikev2 proposal` shows `PQC Key Exchange: none`. None of the Cisco
  sources lists a virtual router as supporting IKEv2 ML-KEM.

#### Running the same playbooks on a C8235-G2 (or another 8000 Series Secure Router)

Nothing is platform-specific in the playbooks, so the same workflow runs on both:

1. Add the routers to the `pqc_routers` group (or set `cbom_target`) with
   `ansible_network_os: cisco.ios.ios` and `ansible_connection: ansible.netcommon.network_cli`, and
   make sure the AAP credential can log in. Both ends of each tunnel must be in the same run.
2. On the router, check `pqc ?` under a test `crypto ikev2 proposal` lists `mlkem1024` and doesn't
   print the "not supported" warning. Cisco's lab used the Advantage license.
3. Run the workflow. Remediation reads the proposal back. If `show crypto ikev2 proposal` shows a
   different ML-KEM than the policy's, it says so (and fails with `cbom_remediate_strict: true`).
   `pqc_validate` (post) checks the config uses exactly the policy's ML-KEM and reports the
   `PQC Key Exchange` the SA negotiated. Set `pqc_validate_require_sa_pqc: true` to also require
   ML-KEM in `show crypto ikev2 sa detailed`.

**Mixed tunnels don't work.** A tunnel between an 8000 Series Secure Router and a C8000V can't come
up with mandatory ML-KEM: the C8000V drops the `pqc` line and the supported end insists on it.
Remediation warns when one run has both kinds of router, and `pqc_validate` (post) shows the
tunnel down. Either keep both ends on supported hardware, set `cbom_policy.pqc_vpn.pqc_optional:
true` (classical fallback, flagged in the CBOM), or leave the unsupported routers out of
`cbom_target`. On a C8000V, the `pqc-vpn` action's explanation includes this warning before you
approve.

What the playbooks do on a platform without support:

- Remediation reads the proposal back with `show crypto ikev2 proposal`. If `PQC Key Exchange` is
  `none`, it explains why and carries on. The tunnels are on `PQC-PROP` with classical DH only
  (AES-256, DH group 20, ESP AES-256-GCM). The "still flagged" check after re-discovery reports
  `pqc-vpn` instead of failing, and `pqc_validate` (post) explains a classical-only but working
  VPN.
- Set `cbom_remediate_strict: true` to fail instead. A dropped PQC line then rolls back to the
  saved running config before re-keying.
- To skip the migration entirely, set `cbom_remediate_pqc_vpn: false`.
- To check a router by hand, enter `pqc mlkem1024` under a test `crypto ikev2 proposal` and look for
  that warning.

The PQC VPN migration runs as its own step after the other actions. If any router in the run
failed before then (and was rolled back), it is skipped on every router, because changing one
tunnel end alone takes the VPN down.

**Alternative on Catalyst 8000 Edge / C8000V: Post-quantum Preshared Keys (PPK, RFC 8784).**
Available from IOS XE 17.11/17.12 on Catalyst 8000 Edge, C8000V and ASR 1000
([Cisco PPK platform table](https://community.cisco.com/kxiwq67737/attachments/kxiwq67737/4461-docs-network-infrastructure/8951/3/Building%20PQC%20Resistant%20WAN_October%2025(1).pdf)).
PPK mixes an extra secret key into the IKEv2 key derivation. That protects recorded traffic
against harvest-now-decrypt-later without ML-KEM, but the keys have to be distributed out of band.
Discovery already reports `ppk` on IKEv2 profiles. `pqc-vpn` doesn't configure PPK.

Notes from the guide for supported hardware:
- Without `optional`, a peer that doesn't support PQC can't connect.
- PQC applies to IPsec child SAs only after a rekey and needs `set pfs`. The plan sets both.
- ML-KEM-1024 can fragment at a 1500-byte MTU. The guide uses `crypto ikev2 fragmentation mtu 1400`;
  the plan uses `cbom_policy.pqc_vpn.fragmentation_mtu` (1200).
- PQC isn't available for IKEv1 or (in 26.1) GETVPN. IOS XE 26.2 adds ML-DSA signatures for
  IKEv2 ([Cisco Live BRKENT-2915](https://www.ciscolive.com/c/dam/r/ciscolive/emea/docs/2026/pdf/BRKENT-2915.pdf)).

Check the current guide before relying on this. Cisco's PQC platform support is changing release
by release.

### What configuration can't fix

On platforms with IKEv2 ML-KEM support (Cisco 8000 Series Secure Routers on IOS XE 26.1+, see above),
the VPN key exchange can be made post-quantum in configuration (`pqc-vpn` above). On the C8000V
in the `pqc/` lab it stays classical. Everything else
can only move asymmetric crypto to its **largest classical** options (CNSA 1.0: RSA ≥ 3072, P-384,
DH ≥ 3072): SSH and HTTPS key exchange, host keys, certificates and image signing are still
quantum-vulnerable. Replacing them with ML-KEM / ML-DSA needs vendor firmware support, and possibly
new hardware. That is why every router with RSA/ECDSA/ECDH/DH left gets a **firmware/hardware**
action. Use it to track against:

- **NSA CNSA 2.0**: new National Security System (NSS) equipment acquisitions should be CNSA 2.0
  compliant from **1 January 2027**. Networking equipment (routers, switches, VPNs) and
  software/firmware signing: CNSA 2.0 *exclusively* by **2030**. Operating systems, web browsers,
  servers and cloud services, and traditional IT: by **2033**. CNSA 2.0 algorithms: ML-KEM-1024,
  ML-DSA-87, LMS/XMSS for firmware signing, AES-256, SHA-384/512. A C8000V can't do CNSA 2.0 key
  exchange, so it doesn't meet the 2027 acquisition rule. 8000 Series Secure Routers do for IKEv2,
  but SSH, certificates and host keys are still RSA/ECDSA on IOS-XE.
- **NIST IR 8547** (draft): quantum-vulnerable algorithms *deprecated* after **2030** and
  *disallowed* after **2035**. PQC standards: FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA).

Check the current NSA/NIST guidance and Cisco's PQC roadmap for your platform before setting dates.

## 6. AAP setup

`setup.yml` creates the job templates **CBOM-Discover**, **CBOM-Report**, **CBOM-Remediate**,
**PQC-Validate** and the workflow **CBOM-PQC-Workflow** (Discover → Report → pqc_validate_pre →
**CBOM-Approval** → Remediate → pqc_validate_post). It uses existing objects:

| Object | Name | Used by |
|---|---|---|
| Project | `Student Project` | all (playbooks at `cbom_router/*.yml`) |
| Inventory | `Workshop Inventory` (routers in group `pqc_routers`, a child of `cisco`) | all |
| Credential | `PQC Router Credential` (Machine, `admin` password login, created by `setup.yml`) | Discover, Remediate, PQC-Validate |
| Credential | `Gitea Credential` (injects `username`, `password`, `email`) | Report, Remediate |
| Execution environment | `ee-validated-25` (`cisco.ios`, `ansible.scm`) | all |

`setup.yml` also creates the label `pqc` and applies it to all four job templates and the workflow. The `pqc_routers` group
and its hosts (`pqc_rtr1`/`pqc_rtr2`, the c8kv routers from the `pqc/` containerlab topology on
ports 2240/2241) are created by `controller_as_code/setup.yml`. Use the name `pqc_routers`, not
`cat8kv`: Workshop Inventory already has a host called `cat8kv`, so AAP won't accept a group with
that name.

In the Automation Dashboard, the saved filter set **PQC** (label `pqc`, last 30 days) shows the PQC
jobs. Controller-as-code can't create dashboard filter sets, and they're saved per user, so make it in
the dashboard UI or with `POST /api/metrics/v1/dashboard_reports/filter_sets/`, using
`{"name": "PQC", "filters": {"label": [<pqc label id>], "period": "last_30_days"}}`.

The routers are logged in to with **PQC Router Credential**, not Workshop Credential. Workshop
Credential also has an SSH key, the routers reject the key, and the SSH library doesn't fall back to
the password. Its password is `admin`, the lab-only default from containerlab's c8000v bootstrap (`username admin privilege 15 algorithm-type scrypt secret admin`, which
replaces the bootstrap's plaintext `password admin`). Change it in AAP if your routers use
something else; `update_secrets: false` keeps `setup.yml` from overwriting it.

Change those names in `setup.yml` if your controller uses different ones. Then load it:

```bash
ansible-navigator run setup_demo.yml -e demo=cbom_router
```

Workflow survey questions:

- `cbom_target`: group or host pattern (default `pqc_routers`).
- `cbom_remediate_ike` and `cbom_remediate_ipsec`: `false`/`true`.
- `cbom_remediate_pqc_vpn`: move the VPN to hybrid ML-KEM IKEv2 after approval (default `true`).

## 7. Running from the CLI

`inventory.yml` doesn't store a password, so pass `-k` (or keep `ansible_password` in Vault).

```bash
# Offline, from the sample c8000v output (no router needed)
ansible-playbook -i tests/inventory.yml site.yml -e cbom_raw_dir=tests/fixtures -e cbom_publish_gitea=false

# Live: discover + report (only change: plaintext users re-created with an scrypt secret)
ansible-playbook -i inventory.yml -k site.yml

# Report again from the last discovery (reads /tmp/cbom_reports/discovery.json)
ansible-playbook -i inventory.yml report.yml

# Is the VPN up? (before the change)
ansible-playbook -i inventory.yml -k pqc_validate.yml -e pqc_validate_stage=pre

# Preview, then apply, the automatic actions (builds its own plan when run outside AAP)
ansible-playbook -i inventory.yml -k remediate.yml --check --diff
ansible-playbook -i inventory.yml -k remediate.yml

# Is the VPN up again, and on hybrid ML-KEM?
ansible-playbook -i inventory.yml -k pqc_validate.yml -e pqc_validate_stage=post
```

Reports are written to `/tmp/cbom_reports/<stage>/`. They are published to Gitea only when
`username`/`password` are defined (the AAP Gitea Credential).

## 8. Known limits

- `pqc-vpn` uses the IOS-XE `pqc mlkem1024` keyword under `crypto ikev2 proposal`, which only takes
  effect on Cisco 8000 Series Secure Routers (IOS XE 26.1+). On Catalyst 8000 Edge / C8000V it is
  dropped (see "Which platforms support IKEv2 ML-KEM"). Adjust `cbom_policy.pqc_vpn` for other KEMs.
  It handles static tunnel interfaces with `tunnel protection`; crypto maps and DMVPN aren't migrated.
- IOS-XE TLS cipher-suite names such as `aes-gcm-sha2` don't state the AES key size, so the
  report assumes 128 and says so in `used-in`. The ECDHE curve comes from
  `show ip http server secure status` when it is shown; otherwise P-256 is assumed.
- Defaults that don't appear in running-config are filled in from known IOS values and marked
  as such: ISAKMP policies (`defaulted-fields`) and IOS default transform-sets (`ios-default`).
  Check them against your release.
- `show` output formats vary slightly between IOS-XE releases. If something is missing, save the
  raw output (`-e cbom_save_raw=true`), add it under `tests/fixtures/<host>/` and adjust the
  parser in `filter_plugins/cbom.py`.
- The remediate verification only confirms that config changes took effect. It doesn't make
  RSA/ECDH quantum-safe (see section 5).
