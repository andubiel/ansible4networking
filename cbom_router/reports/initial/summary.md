# Router CBOM - initial (2026-12-15T15:26:51Z)

CycloneDX 1.6 (ECMA-424) cryptographic bills of materials, one per router
(`<host>.cdx.json`), with findings and the remediation plan in `<host>.plan.json`.

| Router | Model | IOS-XE | Priority | Critical | High | Medium | Quantum-vulnerable | CNSA 2.0 ready |
|---|---|---|---|---|---|---|---|---|
| pqc_rtr1 | C8000V | 26.02.01 | P1 - classically weak crypto, fix now | 1 | 23 | 12 | DH-MODP-2048, DH-MODP-4096, ECDH-P256, ECDH-P384, ECDH-P521, ECDSA-P256, ECDSA-P384, ECDSA-P521, Ed25519, RSA (key size unknown), RSA-2048, RSA-3072, SHA256 with RSA, SHA512 with RSA, X25519 | False |
| pqc_rtr2 | C8000V | 26.02.01 | P1 - classically weak crypto, fix now | 1 | 23 | 12 | DH-MODP-2048, DH-MODP-4096, ECDH-P256, ECDH-P384, ECDH-P521, ECDSA-P256, ECDSA-P384, ECDSA-P521, Ed25519, RSA (key size unknown), RSA-2048, RSA-3072, SHA256 with RSA, SHA512 with RSA, X25519 | False |

Risk levels: **critical** = classically weak today (DES/3DES, MD5, SHA-1, RSA/DH < 2048, cleartext);
**high** = quantum-vulnerable asymmetric crypto (RSA, ECDSA, ECDH, DH: broken by Shor's algorithm);
**medium** = below CNSA 2.0 symmetric/hash strength (AES-128/192, SHA-256: weakened by Grover's algorithm).

## pqc_rtr1

**Priority:** P1 - classically weak crypto, fix now  
**PQC mitigations in place:** none

### Findings

| Risk | Where | Algorithm | Use | Quantum | CNSA 2.0 | Replace with |
|---|---|---|---|---|---|---|
| critical | username admin password | Plaintext / no cryptography | type 0 | classical-weak | not-approved | Use an encrypted, authenticated protocol |
| high | CA Certificate SLA-TrustPoint Trustpool | RSA-2048 | subject public key | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | CA Certificate SLA-TrustPoint Trustpool | SHA256 with RSA | certificate signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | IKEv2 proposal LEGACY-PROP | DH-MODP-2048 | ke (group 14) | vulnerable (shor) | not-approved | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | RSA key R1.example.com | RSA-2048 | key pair | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | RSA key TP-self-signed-1188710259 | RSA-3072 | key pair | vulnerable (shor) | transitional (CNSA 1.0) | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | Router Self-Signed Certificate TP-self-signed-1188710259 | RSA-3072 | subject public key | vulnerable (shor) | transitional (CNSA 1.0) | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | Router Self-Signed Certificate TP-self-signed-1188710259 | SHA512 with RSA | certificate signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH hostkey | ECDSA-P256 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH hostkey | ECDSA-P384 | signature | vulnerable (shor) | transitional (CNSA 1.0) | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH hostkey | ECDSA-P521 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH hostkey | RSA-2048 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | X25519 | key-exchange | vulnerable (shor) | not-approved | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | ECDH-P256 | key-exchange | vulnerable (shor) | not-approved | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | ECDH-P384 | key-exchange | vulnerable (shor) | transitional (CNSA 1.0) | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | ECDH-P521 | key-exchange | vulnerable (shor) | not-approved | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | DH-MODP-2048 | key-exchange | vulnerable (shor) | not-approved | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | DH-MODP-4096 | key-exchange | vulnerable (shor) | transitional (CNSA 1.0) | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH publickey | ECDSA-P256 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH publickey | ECDSA-P384 | signature | vulnerable (shor) | transitional (CNSA 1.0) | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH publickey | ECDSA-P521 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH publickey | Ed25519 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH publickey | RSA (key size unknown) | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH publickey | RSA-2048 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| medium | IKEv2 proposal LEGACY-PROP | AES-128-CBC | encr | grover | not-approved | AES-256-GCM |
| medium | IKEv2 proposal LEGACY-PROP | HMAC-SHA256 | integ | grover | not-approved | HMAC-SHA384 or HMAC-SHA512 |
| medium | IPsec transform-set LEGACY-TS | AES-128-CBC | esp-encr | grover | not-approved | AES-256-GCM |
| medium | IPsec transform-set LEGACY-TS | HMAC-SHA256 | esp | grover | not-approved | HMAC-SHA384 or HMAC-SHA512 |
| medium | SSH encryption | ChaCha20-Poly1305 | cipher | none | not-approved | AES-256-GCM (CNSA 2.0 approved) |
| medium | SSH encryption | AES-128-GCM | cipher | grover | not-approved | AES-256-GCM |
| medium | SSH encryption | AES-128-CTR | cipher | grover | not-approved | AES-256-GCM |
| medium | SSH encryption | AES-192-CTR | cipher | grover | not-approved | AES-256-GCM |
| medium | SSH hostkey | SHA-256 | signature-hash | grover | not-approved | SHA-384 or SHA-512 |
| medium | SSH kex | SHA-256 | kex-hash | grover | not-approved | SHA-384 or SHA-512 |
| medium | SSH publickey | SHA-256 | signature-hash | grover | not-approved | SHA-384 or SHA-512 |
| medium | SSH publickey | Unknown (sk-ecdsa-sha2-nistp256@openssh.com) | publickey | unknown | not-approved | Verify manually |

### Remediation plan

- **Migrate the IPsec VPN (Tunnel0) to hybrid post-quantum IKEv2: ML-KEM-1024 + DH group 20, ESP esp-gcm 256** (peer-coordinated, automatic after approval, toggle `cbom_remediate_pqc_vpn`)  
  IKEv2 on Tunnel0 negotiates only classical (EC)DH (offered proposals: LEGACY-PROP), so recorded traffic can be decrypted later by a quantum computer (harvest-now-decrypt-later). Both tunnel ends must be migrated together: the tunnel is down until the peer has the same proposal. The pre-shared key comes from cbom_pqc_vpn_psk at apply time and is not stored in the plan. WARNING: IKEv2 PQC is only supported on Cisco 8000 Series Secure Routers (IOS XE 26.1+). This C8000V will drop the pqc line, so the tunnel ends up with classical DH only, and a peer that does support PQC won't be able to bring the tunnel up with it.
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
- **Replace SSH RSA host key (2048 bits) with RSA-4096** (config, automatic after approval, toggle `cbom_remediate_ssh_rsa_key`)  
  CNSA 1.0 requires RSA >= 3072. RSA is still quantum-vulnerable; this buys classical margin only.
  ```
  crypto key generate rsa general-keys modulus 4096 label CBOM-SSH-RSA4096
  ip ssh rsa keypair-name CBOM-SSH-RSA4096
  ```
- **Restrict SSH to AES-256 / SHA-2 / P-384+ algorithms** (config, automatic after approval, toggle `cbom_remediate_ssh_algorithms`)  
  SSH offers algorithms outside policy (e.g. AES-128, SHA-1, group14, nistp256, or user keys other than the policy's publickey list).
  ```
  ip ssh server algorithm encryption aes256-gcm aes256-ctr
  ip ssh server algorithm kex ecdh-sha2-nistp384
  ip ssh server algorithm hostkey rsa-sha2-512 rsa-sha2-256
  ip ssh server algorithm publickey ecdsa-sha2-nistp384 rsa-sha2-512
  ```
- **Re-hash username admin password with scrypt (type 9)** (manual, manual)  
  Stored as type 0 (Plaintext / no cryptography). IOS rejects adding a secret while the password exists, so remove and re-create the user from a second session (or console) and test a new login before closing it. Type 0 users are re-created automatically by discovery (cbom_discover_fix_user_secrets).
  ```
  no username admin
  username admin privilege 15 algorithm-type scrypt secret <PASSWORD>
  ```
- **Keep Cisco's built-in CA Certificate SLA-TrustPoint Trustpool (cn=Cisco Licensing Root CA, o=Cisco): it can't be re-enrolled** (vendor, manual)  
  Key rsaEncryption 2048 bits, signature SHA256 with RSA Encryption. This is a Cisco trust anchor shipped with IOS-XE (SLA-TrustPoint is used by Smart Licensing). The router can't re-enroll or re-key it, and removing it breaks the features that rely on it. Cisco replaces it through software updates: track it under the firmware/hardware action.
- **Delete unused RSA key R1.example.com (2048 bits)** (config, automatic after approval, toggle `cbom_remediate_unused_keys`)  
  Not used by SSH (which uses CBOM-SSH-RSA4096) or by any trustpoint. Deleting a key can't be undone, so it is the last change and only runs if 'show ip ssh' confirms SSH uses another key.
  ```
  crypto key zeroize rsa R1.example.com
  ```
- **Plan PQC firmware/hardware path for quantum-vulnerable asymmetric crypto** (firmware/hardware, manual)  
  In use: DH-MODP-2048, DH-MODP-4096, ECDH-P256, ECDH-P384, ECDH-P521, ECDSA-P256, ECDSA-P384, ECDSA-P521, Ed25519, RSA (key size unknown), RSA-2048, RSA-3072, SHA256 with RSA, SHA512 with RSA, X25519. No IOS-XE 26.02.01 configuration removes RSA/ECDSA/ECDH/DH today. Track Cisco PQC support (ML-KEM key exchange, ML-DSA/LMS-signed images) for the C8000V and schedule upgrades or refreshes against CNSA 2.0 (new NSS acquisitions CNSA 2.0 compliant from 1 January 2027; networking equipment and software/firmware signing exclusive by 2030; operating systems, web/cloud services and traditional IT by 2033) and NIST IR 8547 (deprecate 2030, disallow 2035).

## pqc_rtr2

**Priority:** P1 - classically weak crypto, fix now  
**PQC mitigations in place:** none

### Findings

| Risk | Where | Algorithm | Use | Quantum | CNSA 2.0 | Replace with |
|---|---|---|---|---|---|---|
| critical | username admin password | Plaintext / no cryptography | type 0 | classical-weak | not-approved | Use an encrypted, authenticated protocol |
| high | CA Certificate SLA-TrustPoint Trustpool | RSA-2048 | subject public key | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | CA Certificate SLA-TrustPoint Trustpool | SHA256 with RSA | certificate signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | IKEv2 proposal LEGACY-PROP | DH-MODP-2048 | ke (group 14) | vulnerable (shor) | not-approved | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | RSA key R2.example.com | RSA-2048 | key pair | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | RSA key TP-self-signed-1188710259 | RSA-3072 | key pair | vulnerable (shor) | transitional (CNSA 1.0) | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | Router Self-Signed Certificate TP-self-signed-1188710259 | RSA-3072 | subject public key | vulnerable (shor) | transitional (CNSA 1.0) | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | Router Self-Signed Certificate TP-self-signed-1188710259 | SHA512 with RSA | certificate signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH hostkey | ECDSA-P256 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH hostkey | ECDSA-P384 | signature | vulnerable (shor) | transitional (CNSA 1.0) | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH hostkey | ECDSA-P521 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH hostkey | RSA-2048 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | X25519 | key-exchange | vulnerable (shor) | not-approved | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | ECDH-P256 | key-exchange | vulnerable (shor) | not-approved | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | ECDH-P384 | key-exchange | vulnerable (shor) | transitional (CNSA 1.0) | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | ECDH-P521 | key-exchange | vulnerable (shor) | not-approved | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | DH-MODP-2048 | key-exchange | vulnerable (shor) | not-approved | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH kex | DH-MODP-4096 | key-exchange | vulnerable (shor) | transitional (CNSA 1.0) | ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH publickey | ECDSA-P256 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH publickey | ECDSA-P384 | signature | vulnerable (shor) | transitional (CNSA 1.0) | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH publickey | ECDSA-P521 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH publickey | Ed25519 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing |
| high | SSH publickey | RSA (key size unknown) | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| high | SSH publickey | RSA-2048 | signature | vulnerable (shor) | not-approved | ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing; ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition |
| medium | IKEv2 proposal LEGACY-PROP | AES-128-CBC | encr | grover | not-approved | AES-256-GCM |
| medium | IKEv2 proposal LEGACY-PROP | HMAC-SHA256 | integ | grover | not-approved | HMAC-SHA384 or HMAC-SHA512 |
| medium | IPsec transform-set LEGACY-TS | AES-128-CBC | esp-encr | grover | not-approved | AES-256-GCM |
| medium | IPsec transform-set LEGACY-TS | HMAC-SHA256 | esp | grover | not-approved | HMAC-SHA384 or HMAC-SHA512 |
| medium | SSH encryption | ChaCha20-Poly1305 | cipher | none | not-approved | AES-256-GCM (CNSA 2.0 approved) |
| medium | SSH encryption | AES-128-GCM | cipher | grover | not-approved | AES-256-GCM |
| medium | SSH encryption | AES-128-CTR | cipher | grover | not-approved | AES-256-GCM |
| medium | SSH encryption | AES-192-CTR | cipher | grover | not-approved | AES-256-GCM |
| medium | SSH hostkey | SHA-256 | signature-hash | grover | not-approved | SHA-384 or SHA-512 |
| medium | SSH kex | SHA-256 | kex-hash | grover | not-approved | SHA-384 or SHA-512 |
| medium | SSH publickey | SHA-256 | signature-hash | grover | not-approved | SHA-384 or SHA-512 |
| medium | SSH publickey | Unknown (sk-ecdsa-sha2-nistp256@openssh.com) | publickey | unknown | not-approved | Verify manually |

### Remediation plan

- **Migrate the IPsec VPN (Tunnel0) to hybrid post-quantum IKEv2: ML-KEM-1024 + DH group 20, ESP esp-gcm 256** (peer-coordinated, automatic after approval, toggle `cbom_remediate_pqc_vpn`)  
  IKEv2 on Tunnel0 negotiates only classical (EC)DH (offered proposals: LEGACY-PROP), so recorded traffic can be decrypted later by a quantum computer (harvest-now-decrypt-later). Both tunnel ends must be migrated together: the tunnel is down until the peer has the same proposal. The pre-shared key comes from cbom_pqc_vpn_psk at apply time and is not stored in the plan. WARNING: IKEv2 PQC is only supported on Cisco 8000 Series Secure Routers (IOS XE 26.1+). This C8000V will drop the pqc line, so the tunnel ends up with classical DH only, and a peer that does support PQC won't be able to bring the tunnel up with it.
  ```
  crypto ikev2 keyring PQC-KEYS
   peer R1
    address 10.0.0.1
    pre-shared-key local __PQC_PSK__
    pre-shared-key remote __PQC_PSK__
  crypto ikev2 fragmentation mtu 1200
  crypto ikev2 proposal PQC-PROP
   encryption aes-cbc-256
   integrity sha512
   group 20
   pqc mlkem1024
  crypto ikev2 profile PQC-PROF
   match identity remote address 10.0.0.1 255.255.255.255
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
- **Replace SSH RSA host key (2048 bits) with RSA-4096** (config, automatic after approval, toggle `cbom_remediate_ssh_rsa_key`)  
  CNSA 1.0 requires RSA >= 3072. RSA is still quantum-vulnerable; this buys classical margin only.
  ```
  crypto key generate rsa general-keys modulus 4096 label CBOM-SSH-RSA4096
  ip ssh rsa keypair-name CBOM-SSH-RSA4096
  ```
- **Restrict SSH to AES-256 / SHA-2 / P-384+ algorithms** (config, automatic after approval, toggle `cbom_remediate_ssh_algorithms`)  
  SSH offers algorithms outside policy (e.g. AES-128, SHA-1, group14, nistp256, or user keys other than the policy's publickey list).
  ```
  ip ssh server algorithm encryption aes256-gcm aes256-ctr
  ip ssh server algorithm kex ecdh-sha2-nistp384
  ip ssh server algorithm hostkey rsa-sha2-512 rsa-sha2-256
  ip ssh server algorithm publickey ecdsa-sha2-nistp384 rsa-sha2-512
  ```
- **Re-hash username admin password with scrypt (type 9)** (manual, manual)  
  Stored as type 0 (Plaintext / no cryptography). IOS rejects adding a secret while the password exists, so remove and re-create the user from a second session (or console) and test a new login before closing it. Type 0 users are re-created automatically by discovery (cbom_discover_fix_user_secrets).
  ```
  no username admin
  username admin privilege 15 algorithm-type scrypt secret <PASSWORD>
  ```
- **Keep Cisco's built-in CA Certificate SLA-TrustPoint Trustpool (cn=Cisco Licensing Root CA, o=Cisco): it can't be re-enrolled** (vendor, manual)  
  Key rsaEncryption 2048 bits, signature SHA256 with RSA Encryption. This is a Cisco trust anchor shipped with IOS-XE (SLA-TrustPoint is used by Smart Licensing). The router can't re-enroll or re-key it, and removing it breaks the features that rely on it. Cisco replaces it through software updates: track it under the firmware/hardware action.
- **Delete unused RSA key R2.example.com (2048 bits)** (config, automatic after approval, toggle `cbom_remediate_unused_keys`)  
  Not used by SSH (which uses CBOM-SSH-RSA4096) or by any trustpoint. Deleting a key can't be undone, so it is the last change and only runs if 'show ip ssh' confirms SSH uses another key.
  ```
  crypto key zeroize rsa R2.example.com
  ```
- **Plan PQC firmware/hardware path for quantum-vulnerable asymmetric crypto** (firmware/hardware, manual)  
  In use: DH-MODP-2048, DH-MODP-4096, ECDH-P256, ECDH-P384, ECDH-P521, ECDSA-P256, ECDSA-P384, ECDSA-P521, Ed25519, RSA (key size unknown), RSA-2048, RSA-3072, SHA256 with RSA, SHA512 with RSA, X25519. No IOS-XE 26.02.01 configuration removes RSA/ECDSA/ECDH/DH today. Track Cisco PQC support (ML-KEM key exchange, ML-DSA/LMS-signed images) for the C8000V and schedule upgrades or refreshes against CNSA 2.0 (new NSS acquisitions CNSA 2.0 compliant from 1 January 2027; networking equipment and software/firmware signing exclusive by 2030; operating systems, web/cloud services and traditional IT by 2033) and NIST IR 8547 (deprecate 2030, disallow 2035).

