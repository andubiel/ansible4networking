# -*- coding: utf-8 -*-
"""Cryptographic Bill of Materials (CBOM) filters for Cisco IOS-XE routers.

cbom_parse_ios  raw show-command output (dict: command -> text) -> structured crypto inventory
cbom_build      {host: inventory} + policy + toggles -> CycloneDX 1.6 CBOM, findings,
                quantum-risk summary and remediation plan per host

Both filters are pure Python (no device access). They are used by the cbom_discover,
cbom_report and cbom_remediate roles and live next to the playbooks so every playbook in
cbom_router/ can load them.
"""

from __future__ import absolute_import, division, print_function

__metaclass__ = type

import datetime
import ipaddress
import re
import uuid

from ansible.errors import AnsibleFilterError

TOOL_NAME = "ansible4networking cbom_router"
TOOL_VERSION = "1.0.0"
PROP_NS = "cbom-router:"
RISKS = ["critical", "high", "medium", "low"]

CMD_VERSION = "show version"
CMD_RUN = "show running-config"
CMD_SSH = "show ip ssh"
CMD_RSA = "show crypto key mypubkey rsa"
CMD_EC = "show crypto key mypubkey ec"
CMD_CERTS = "show crypto pki certificates verbose"
CMD_HTTPS = "show ip http server secure status"
CMD_SNMP = "show snmp user"
CMD_IKEV2 = "show crypto ikev2 proposal"

# ---------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------


def _txt(outputs, cmd):
    val = outputs.get(cmd) or ""
    if isinstance(val, (list, tuple)):
        val = "\n".join(str(x) for x in val)
    return str(val).replace("\r", "")


def _tree(config):
    """Indentation-based tree of an IOS running-config."""
    root = []
    stack = [(-1, root)]
    for raw in config.splitlines():
        text = raw.strip()
        if not text or text == "!" or text.startswith(("Building configuration", "Current configuration")):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        node = {"text": text, "children": []}
        while stack[-1][0] >= indent:
            stack.pop()
        stack[-1][1].append(node)
        stack.append((indent, node["children"]))
    return root


def _top(tree, prefix):
    return [n for n in tree if n["text"].startswith(prefix)]


def _walk(nodes):
    for node in nodes:
        yield node
        for child in _walk(node["children"]):
            yield child


def _iso(value):
    """'12:00:00 UTC Jan 1 2024' -> '2024-01-01T12:00:00Z' (None if not parseable)."""
    if not value:
        return None
    text = " ".join(str(value).split())
    for fmt in ("%H:%M:%S %Z %b %d %Y", "%H:%M:%S.%f %Z %b %d %Y", "%H:%M:%S %Z %a %b %d %Y"):
        try:
            return datetime.datetime.strptime(text, fmt).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    return None


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "-", str(text).lower()).strip("-")


def _nearest(values, target):
    return min(values, key=lambda v: abs(v - target))


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------------------
# Parsing (discover)
# ---------------------------------------------------------------------------------------


def _parse_version(text):
    platform = {"os": "IOS-XE", "version": None, "model": None, "serial": None}
    m = re.search(r"Cisco IOS[ -]XE Software, Version\s+(\S+)", text) or re.search(r"Version\s+([\w.()]+)", text)
    if m:
        platform["version"] = m.group(1).rstrip(",")
    m = re.search(r"^cisco\s+(\S+)\s+\(", text, re.M | re.I)
    if m:
        platform["model"] = m.group(1)
    m = re.search(r"Processor board ID\s+(\S+)", text)
    if m:
        platform["serial"] = m.group(1)
    return platform


def _parse_keys(text, kind):
    keys, cur, pending, in_data = [], None, None, False
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"%?\s*Key pair was generated at:\s*(.+)", s)
        if m:
            pending = m.group(1).strip()
            continue
        m = re.match(r"Key name:\s*(\S+)", s)
        if m:
            cur = {"name": m.group(1), "type": kind, "generated": _iso(pending), "usage": None, "bits": None, "_hex": ""}
            keys.append(cur)
            pending, in_data = None, False
            continue
        if cur is None:
            continue
        m = re.match(r"Key type:\s*\S+\s+KEYS(?:\s+(\d+)\s*bits)?", s, re.I)
        if m:
            if m.group(1):
                cur["bits"] = int(m.group(1))
            continue
        m = re.match(r"Usage:\s*(.+)", s)
        if m:
            cur["usage"] = m.group(1)
            continue
        if s.startswith("Key Data"):
            in_data = True
            continue
        if in_data and s and re.fullmatch(r"[0-9A-Fa-f ]+", s):
            cur["_hex"] += s.replace(" ", "")
        elif in_data and s:
            in_data = False
    for key in keys:
        der_len = len(key.pop("_hex")) // 2
        if kind == "rsa" and not key["bits"] and der_len:
            # SubjectPublicKeyInfo length ~= modulus bytes + 36 bytes of DER overhead
            key["bits"] = _nearest([512, 768, 1024, 1536, 2048, 3072, 4096, 8192], (der_len - 36) * 8)
        if kind == "ec":
            if not key["bits"] and der_len:
                key["bits"] = 256 if der_len < 100 else 384 if der_len < 140 else 521
            key["curve"] = {256: "P256", 384: "P384", 521: "P521"}.get(key["bits"])
    return keys


def _dn(lines, label):
    for i, line in enumerate(lines):
        if line.strip() == label + ":":
            indent = len(line) - len(line.lstrip())
            parts = []
            for nxt in lines[i + 1:]:
                if not nxt.strip() or len(nxt) - len(nxt.lstrip()) <= indent:
                    break
                s = nxt.strip()
                if "=" in s and not s.startswith("Name:"):
                    parts.append(s)
            return ", ".join(parts) or None
    return None


def _parse_certs(text):
    certs = []
    header = r"(?:Router Self-Signed Certificate|CA Certificate|Router Certificate|Certificate)"
    for block in re.split(r"^(?=%s\s*$)" % header, text, flags=re.M):
        lines = block.splitlines()
        if not lines or not re.match(r"^%s\s*$" % header, lines[0]):
            continue

        def grab(pattern):
            m = re.search(pattern, block, re.M)
            return m.group(1).strip() if m else None

        bits = grab(r"(?:RSA|EC) Public Key:\s*\((\d+)\s*bit")
        start, end = grab(r"start date:\s*(.+)$"), grab(r"end\s+date:\s*(.+)$")
        certs.append({
            "kind": lines[0].strip(),
            "status": grab(r"Status:\s*(\S+)"),
            "serial": grab(r"Certificate Serial Number(?:\s*\(hex\))?\s*:\s*(\S+)"),
            "usage": grab(r"Certificate Usage:\s*(.+)$"),
            "issuer": _dn(lines, "Issuer"),
            "subject": _dn(lines, "Subject"),
            "not_before": _iso(start), "not_before_raw": start,
            "not_after": _iso(end), "not_after_raw": end,
            "key_algorithm": grab(r"Public Key Algorithm:\s*(\S+)"),
            "key_bits": int(bits) if bits else None,
            "signature_algorithm": grab(r"Signature Algorithm:\s*(.+)$"),
            "trustpoints": (grab(r"Associated Trustpoints:\s*(.+)$") or "").split(),
        })
    return certs


def _parse_ssh(text, tree, rsa_keys):
    flat = [n["text"] for n in tree]
    cfg, keypair, version = {}, None, None
    for t in flat:
        m = re.match(r"ip ssh server algorithm (encryption|mac|kex|hostkey|publickey)\s+(.+)", t)
        if m:
            cfg[m.group(1)] = m.group(2).split()
        m = re.match(r"ip ssh rsa keypair-name (\S+)", t)
        if m:
            keypair = m.group(1)
        m = re.match(r"ip ssh version (\d)", t)
        if m:
            version = m.group(1) + ".0"
    show, modulus, enabled = {}, None, None
    if text.strip():
        m = re.search(r"SSH (Enabled|Disabled)\s*-\s*version\s*(\S+)", text)
        if m:
            enabled, version = m.group(1) == "Enabled", m.group(2)
        names = {"Hostkey": "hostkey", "Encryption": "encryption", "MAC": "mac", "KEX": "kex",
                 "Authentication Publickey": "publickey"}
        for m in re.finditer(r"^\s*(Hostkey|Encryption|MAC|KEX|Authentication Publickey)\s+Algorithms\s*:\s*(.*)$", text, re.M):
            show[names[m.group(1)]] = [x for x in re.split(r"[,\s]+", m.group(2)) if x]
        m = re.search(r"Modulus Size\s*:\s*(\d+)", text)
        if m:
            modulus = int(m.group(1))
        m = re.search(r"IOS Keys in SECSH format\([^)]*\)\s*:\s*(\S+)", text)
        if m and not keypair:
            keypair = m.group(1)
    if enabled is False:
        return None
    ssh_cfg = cfg or keypair or version or any("transport input ssh" in n["text"] for n in _walk(tree))
    if not show and not ssh_cfg:
        return None
    algorithms = {k: show.get(k) or cfg.get(k) or [] for k in ("encryption", "mac", "kex", "hostkey", "publickey")}
    if not modulus and keypair:
        modulus = next((k["bits"] for k in rsa_keys if k["name"] == keypair), None)
    return {
        "kind": "protocol", "protocol": "ssh", "name": "SSH server",
        "version": version, "algorithms": algorithms, "configured": cfg,
        "hostkey_keypair": keypair, "hostkey_rsa_bits": modulus,
        "source": CMD_SSH if show else CMD_RUN,
    }


def parse_ios(outputs, hostname=None):
    """Turn raw IOS-XE show output into a structured crypto inventory."""
    if not isinstance(outputs, dict):
        raise AnsibleFilterError("cbom_parse_ios expects a dict of {command: output}")
    run = _txt(outputs, CMD_RUN)
    tree = _tree(run)
    flat = [n["text"] for n in tree]
    assets = []

    rsa_keys = _parse_keys(_txt(outputs, CMD_RSA), "rsa")
    ec_keys = _parse_keys(_txt(outputs, CMD_EC), "ec")
    certs = _parse_certs(_txt(outputs, CMD_CERTS))

    trustpoints = []
    for n in _top(tree, "crypto pki trustpoint "):
        tp = {"name": n["text"].split()[3], "rsakeypair": None, "eckeypair": None, "hash": None}
        for c in n["children"]:
            parts = c["text"].split()
            if parts[0] in ("rsakeypair", "eckeypair", "hash") and len(parts) > 1:
                tp[parts[0]] = parts[1]
        trustpoints.append(tp)

    # --- SSH -------------------------------------------------------------------------
    ssh = _parse_ssh(_txt(outputs, CMD_SSH), tree, rsa_keys)
    if ssh:
        assets.append(ssh)

    # --- HTTP / HTTPS ----------------------------------------------------------------
    if "ip http server" in flat:
        assets.append({"kind": "protocol", "protocol": "http", "name": "HTTP server (cleartext)", "source": CMD_RUN})
    https_txt = _txt(outputs, CMD_HTTPS)
    secure_on = "ip http secure-server" in flat or bool(re.search(r"secure server status:\s*Enabled", https_txt, re.I))
    if secure_on:
        ciphers, versions, tp = [], [], None
        for t in flat:
            m = re.match(r"ip http secure-ciphersuite\s+(.+)", t)
            if m:
                ciphers = m.group(1).split()
            m = re.match(r"ip http tls-version\s+(.+)", t)
            if m:
                versions = m.group(1).split()
            m = re.match(r"ip http secure-trustpoint\s+(\S+)", t)
            if m:
                tp = m.group(1)
        if not ciphers:
            m = re.search(r"secure server ciphersuite:\s*(.+)$", https_txt, re.M | re.I)
            ciphers = m.group(1).split() if m else []
        if not versions:
            m = re.search(r"secure server TLS version:\s*(.+)$", https_txt, re.M | re.I)
            versions = m.group(1).split() if m else []
        if not tp:
            m = re.search(r"secure server trustpoint:\s*(\S+)", https_txt, re.I)
            tp = m.group(1) if m else None
        m = re.search(r"ECDHE curve:\s*(\S+)", https_txt, re.I)
        assets.append({"kind": "protocol", "protocol": "tls", "name": "HTTPS (ip http secure-server)",
                       "versions": versions, "ciphersuites": ciphers, "trustpoint": tp,
                       "ecdhe_curve": m.group(1) if m else None,
                       "configured": any(t.startswith("ip http secure-ciphersuite") for t in flat),
                       "source": CMD_HTTPS if https_txt.strip() else CMD_RUN})

    # --- IKEv2 -----------------------------------------------------------------------
    ike_profiles = _top(tree, "crypto ikev2 profile ")
    named = set()
    for n in _top(tree, "crypto ikev2 proposal "):
        name = n["text"].split()[3]
        named.add(name)
        tr = {"encr": [], "integ": [], "prf": [], "group": [], "pqc": []}
        pqc_optional = False
        for c in n["children"]:
            parts = c["text"].split()
            key = {"encryption": "encr", "integrity": "integ", "prf": "prf", "group": "group", "pqc": "pqc"}.get(parts[0])
            if key == "pqc":
                # 'pqc mlkem768 [optional]': ML-KEM additional key exchange (RFC 9370), hybrid with the DH group
                pqc_optional = pqc_optional or "optional" in parts[1:]
                tr["pqc"] += [x for x in parts[1:] if x != "optional"]
            elif key:
                tr[key] += parts[1:]
        assets.append({"kind": "protocol", "protocol": "ike", "version": "2", "name": "IKEv2 proposal " + name,
                       "proposal": name, "transforms": tr, "pqc_optional": pqc_optional, "default": False,
                       "source": CMD_RUN})
        for kem in tr["pqc"]:
            for grp in tr["group"]:
                assets.append({"kind": "mitigation", "name": "IKEv2 hybrid key exchange (proposal %s)" % name,
                               "algorithm": _hybrid_key(grp, kem), "source": CMD_RUN})
    if ike_profiles and not _top(tree, "crypto ikev2 policy "):
        # Default IKEv2 policy -> default proposal; take its contents from the show output
        for blk in re.split(r"(?=IKEv2 proposal\s*:)", _txt(outputs, CMD_IKEV2)):
            m = re.match(r"\s*IKEv2 proposal\s*:\s*(\S+)", blk)
            if not m or m.group(1) in named:
                continue

            def field(label):
                fm = re.search(r"%s\s*:\s*(.+)$" % label, blk, re.M)
                return fm.group(1) if fm else ""

            tr = {"encr": field("Encryption").split(), "integ": field("Integrity").split(),
                  "prf": field("PRF").split(), "group": re.findall(r"Group\s*(\d+)", field("DH Group"))}
            assets.append({"kind": "protocol", "protocol": "ike", "version": "2",
                           "name": "IKEv2 proposal " + m.group(1), "proposal": m.group(1),
                           "transforms": tr, "default": True, "source": CMD_IKEV2})
    for n in ike_profiles:
        auths, ppk = [], False
        for c in _walk(n["children"]):
            m = re.match(r"authentication (?:local|remote) (\S+)", c["text"])
            if m and m.group(1) not in auths:
                auths.append(m.group(1))
            if c["text"].startswith("ppk "):
                ppk = True
        assets.append({"kind": "protocol", "protocol": "ike", "version": "2", "name": "IKEv2 profile " + n["text"].split()[3],
                       "auth": auths, "ppk": ppk, "source": CMD_RUN})
    for n in _top(tree, "crypto ikev2 keyring "):
        if any(c["text"].startswith("ppk ") for c in _walk(n["children"])):
            assets.append({"kind": "mitigation", "name": "IKEv2 PPK (keyring %s)" % n["text"].split()[3],
                           "algorithm": "IKEv2-PPK", "source": CMD_RUN})
    if any(a.get("ppk") for a in assets):
        assets.append({"kind": "mitigation", "name": "IKEv2 PPK (profile)", "algorithm": "IKEv2-PPK", "source": CMD_RUN})

    # --- IKEv1 / ISAKMP --------------------------------------------------------------
    for n in _top(tree, "crypto isakmp policy "):
        tr = {"encr": "des", "hash": "sha", "auth": "rsa-sig", "group": "1"}  # IOS defaults (hidden in config)
        defaulted = set(tr)
        for c in n["children"]:
            parts = c["text"].split()
            key = {"encr": "encr", "encryption": "encr", "hash": "hash", "authentication": "auth", "group": "group"}.get(parts[0])
            if key and len(parts) > 1:
                tr[key] = " ".join(parts[1:])
                defaulted.discard(key)
        assets.append({"kind": "protocol", "protocol": "ike", "version": "1", "name": "ISAKMP policy " + n["text"].split()[3],
                       "transforms": tr, "defaulted": sorted(defaulted), "source": CMD_RUN})

    # --- IPsec -----------------------------------------------------------------------
    ipsec_in_use = bool(_top(tree, "crypto map ") or _top(tree, "crypto ipsec profile ")
                        or any(n["text"].startswith("tunnel protection ipsec") for n in _walk(tree)))
    ts_nodes = _top(tree, "crypto ipsec transform-set ")
    for n in ts_nodes:
        parts = n["text"].split()
        toks, i = [], 4
        while i < len(parts):
            if i + 1 < len(parts) and parts[i + 1].isdigit():
                toks.append(parts[i] + " " + parts[i + 1])
                i += 2
            else:
                toks.append(parts[i])
                i += 1
        mode = next((c["text"].split()[1] for c in n["children"] if c["text"].startswith("mode ")), None)
        assets.append({"kind": "protocol", "protocol": "ipsec", "name": "transform-set " + parts[3], "transform_set": parts[3],
                       "transforms": toks, "mode": mode, "default": False, "source": CMD_RUN})
    if ipsec_in_use and not ts_nodes:
        for name, toks in (("#$!default_transform_set_1", ["esp-aes", "esp-sha-hmac"]),
                           ("#$!default_transform_set_0", ["esp-3des", "esp-sha-hmac"])):
            assets.append({"kind": "protocol", "protocol": "ipsec", "name": "transform-set " + name, "transform_set": name,
                           "transforms": toks, "mode": None, "default": True, "source": "IOS default"})

    # --- SNMP ------------------------------------------------------------------------
    for blk in re.split(r"(?=^User name:)", _txt(outputs, CMD_SNMP), flags=re.M):
        m = re.match(r"User name:\s*(\S+)", blk)
        if not m:
            continue

        def sfield(label):
            fm = re.search(r"%s:\s*(.+)$" % label, blk, re.M)
            return fm.group(1).strip() if fm else None

        assets.append({"kind": "protocol", "protocol": "snmp", "name": "SNMPv3 user " + m.group(1), "user": m.group(1),
                       "group": sfield("Group-name"), "auth": sfield("Authentication Protocol"),
                       "priv": sfield("Privacy Protocol"), "source": CMD_SNMP})
    communities = len(_top(tree, "snmp-server community "))
    if communities:
        assets.append({"kind": "protocol", "protocol": "snmp", "name": "SNMPv1/v2c communities (cleartext)",
                       "communities": communities, "source": CMD_RUN})

    # --- NTP / key chains ------------------------------------------------------------
    for t in flat:
        m = re.match(r"ntp authentication-key (\d+) (\S+)", t)
        if m:
            assets.append({"kind": "protocol", "protocol": "ntp", "name": "NTP authentication-key " + m.group(1),
                           "key_id": m.group(1), "alg": m.group(2), "source": CMD_RUN})
    for n in _top(tree, "key chain "):
        chain = n["text"].split()[2]
        for k in n["children"]:
            if not k["text"].startswith("key "):
                continue
            alg, has_key = None, False
            for c in k["children"]:
                if c["text"].startswith("cryptographic-algorithm "):
                    alg = c["text"].split()[1]
                if c["text"].startswith("key-string"):
                    has_key = True
            if has_key:
                assets.append({"kind": "protocol", "protocol": "keychain", "name": "key chain %s %s" % (chain, k["text"]),
                               "chain": chain, "key_id": k["text"].split()[1], "alg": alg or "md5-default", "source": CMD_RUN})

    # --- Local secrets (type only, never the hash) -----------------------------------
    for t in flat:
        m = re.match(r"enable secret (\d+) ", t)
        if m:
            assets.append({"kind": "password", "name": "enable secret", "context": "enable secret", "type": m.group(1)})
        m = re.match(r"enable password (?:(\d+) )?\S+", t)
        if m:
            assets.append({"kind": "password", "name": "enable password", "context": "enable password", "type": m.group(1) or "0"})
        m = re.match(r"username (\S+) .*?\b(secret|password) (?:(\d+) )?\S+", t)
        if m:
            pm = re.search(r"\bprivilege (\d+)", t)
            assets.append({"kind": "password", "name": "username %s %s" % (m.group(1), m.group(2)), "user": m.group(1),
                           "context": "username " + m.group(2), "type": m.group(3) or "0",
                           "privilege": pm.group(1) if pm else None})
    for n in _top(tree, "line "):
        for c in n["children"]:
            m = re.match(r"password (?:(\d+) )?\S+", c["text"])
            if m:
                assets.append({"kind": "password", "name": n["text"] + " password", "context": "line password",
                               "line": n["text"], "type": m.group(1) or "0"})

    # --- Keys and certificates -------------------------------------------------------
    for k in rsa_keys + ec_keys:
        assets.append(dict(k, kind="key", name="%s key %s" % (k["type"].upper(), k["name"])))
    for c in certs:
        assets.append(dict(c, kind="certificate", name="%s %s" % (c["kind"], " ".join(c["trustpoints"]) or c["serial"])))

    platform = _parse_version(_txt(outputs, CMD_VERSION))
    name = next((t.split(None, 1)[1] for t in flat if t.startswith("hostname ")), hostname)
    return {
        "inventory_hostname": hostname, "hostname": name, "platform": platform,
        "collected_at": _now(), "trustpoints": trustpoints, "ipsec_in_use": ipsec_in_use,
        "commands_collected": sorted(k for k, v in outputs.items() if v),
        "assets": assets,
        "vpn": _parse_vpn(tree),
    }


def _parse_vpn(tree):
    """Map each IPsec-protected tunnel to the crypto objects it depends on.

    Used to plan the post-quantum VPN migration (which objects to create, re-point and
    remove) and by pqc_validate to find the tunnels and their peers. No keys or secrets
    are copied: only object names, addresses and transforms.
    """
    def kids(node):
        return [c["text"] for c in node["children"]]

    proposals = {}
    for n in _top(tree, "crypto ikev2 proposal "):
        pqc = [t for c in kids(n) if c.startswith("pqc ") for t in c.split()[1:] if t != "optional"]
        proposals[n["text"].split()[3]] = {
            "pqc": pqc, "pqc_optional": any(c.startswith("pqc ") and "optional" in c.split() for c in kids(n))}
    policies = []
    for n in _top(tree, "crypto ikev2 policy "):
        policies.append({"name": n["text"].split()[3],
                         "proposals": [t for c in kids(n) if c.startswith("proposal ") for t in c.split()[1:]],
                         "match": [c for c in kids(n) if c.startswith("match ")]})
    keyrings = {}
    for n in _top(tree, "crypto ikev2 keyring "):
        peers = []
        for c in n["children"]:
            if c["text"].startswith("peer "):
                addr = next((k.split()[1] for k in kids(c) if k.startswith("address ")), None)
                peers.append({"name": c["text"].split(None, 1)[1], "address": addr})
        keyrings[n["text"].split()[3]] = {"peers": peers}
    ike_profiles = {}
    for n in _top(tree, "crypto ikev2 profile "):
        kr = next((c.split()[2] for c in kids(n) if c.startswith("keyring local ")), None)
        ike_profiles[n["text"].split()[3]] = {"keyring": kr}
    ipsec_profiles = {}
    for n in _top(tree, "crypto ipsec profile "):
        p = {"transform_sets": [], "ikev2_profile": None, "pfs": None}
        for c in kids(n):
            parts = c.split()
            if c.startswith("set transform-set "):
                p["transform_sets"] += parts[2:]
            elif c.startswith("set ikev2-profile "):
                p["ikev2_profile"] = parts[2]
            elif c.startswith("set pfs"):
                p["pfs"] = parts[2] if len(parts) > 2 else "default"
        ipsec_profiles[n["text"].split()[3]] = p
    # References from crypto maps (not migrated, so anything they use must be kept)
    map_refs = {"transform_sets": [], "ikev2_profiles": []}
    for n in _top(tree, "crypto map "):
        for c in kids(n):
            if c.startswith("set transform-set "):
                map_refs["transform_sets"] += c.split()[2:]
            elif c.startswith("set ikev2-profile "):
                map_refs["ikev2_profiles"].append(c.split()[2])
    tunnels = []
    for n in _top(tree, "interface Tunnel"):
        t = {"interface": n["text"].split()[1], "source": None, "destination": None, "mode": None,
             "address": None, "peer_address": None, "ipsec_profile": None}
        for c in kids(n):
            parts = c.split()
            if c.startswith("tunnel source "):
                t["source"] = parts[2]
            elif c.startswith("tunnel destination "):
                t["destination"] = parts[2]
            elif c.startswith("tunnel mode "):
                t["mode"] = " ".join(parts[2:])
            elif c.startswith("tunnel protection ipsec profile "):
                t["ipsec_profile"] = parts[4]
            elif c.startswith("ip address ") and len(parts) >= 4 and parts[-1] != "secondary":
                t["address"] = "%s/%s" % (parts[2], parts[3])
        if not t["ipsec_profile"]:
            continue
        if t["address"]:
            # Point-to-point tunnel subnet (/30 or /31): the other address is the peer's tunnel IP
            try:
                iface = ipaddress.ip_interface(t["address"])
                if iface.network.prefixlen >= 30:
                    others = [str(h) for h in (iface.network.hosts() if iface.network.prefixlen == 30 else iface.network)
                              if h != iface.ip]
                    t["peer_address"] = others[0] if others else None
                t["address"] = str(iface.with_prefixlen)
            except ValueError:
                pass
        ip = ipsec_profiles.get(t["ipsec_profile"], {})
        t["transform_sets"] = ip.get("transform_sets", [])
        t["ikev2_profile"] = ip.get("ikev2_profile")
        t["keyring"] = ike_profiles.get(t["ikev2_profile"] or "", {}).get("keyring")
        peer = next((p for p in keyrings.get(t["keyring"] or "", {}).get("peers", [])
                     if p["address"] == t["destination"]), None)
        t["peer_name"] = peer["name"] if peer else None
        # IKEv2 policies are global: every proposal they offer can be negotiated on this tunnel.
        # No policy = the IOS default policy/proposal (classical only).
        offered = [x for pol in policies for x in pol["proposals"]]
        t["proposals"] = offered
        t["kems"] = sorted({k for x in offered for k in proposals.get(x, {}).get("pqc", [])})
        t["pqc"] = bool(offered) and all(proposals.get(x, {}).get("pqc") and not proposals[x]["pqc_optional"]
                                         for x in offered)
        tunnels.append(t)
    return {"tunnels": tunnels, "policies": policies, "proposals": proposals, "keyrings": keyrings,
            "ikev2_profiles": ike_profiles, "ipsec_profiles": ipsec_profiles, "crypto_map_refs": map_refs}


# ---------------------------------------------------------------------------------------
# Algorithm registry and quantum-risk classification
# ---------------------------------------------------------------------------------------

_CURVES = {"P256": ("secp256r1", 128), "P384": ("secp384r1", 192), "P521": ("secp521r1", 256)}
_IFC_BITS = {512: 56, 768: 60, 1024: 80, 1536: 96, 2048: 112, 3072: 128, 4096: 140, 6144: 170, 8192: 192}
_AES_OID = {("128", "ECB"): "2.16.840.1.101.3.4.1.1", ("128", "CBC"): "2.16.840.1.101.3.4.1.2",
            ("128", "CFB"): "2.16.840.1.101.3.4.1.4", ("128", "GCM"): "2.16.840.1.101.3.4.1.6",
            ("128", "CCM"): "2.16.840.1.101.3.4.1.7", ("192", "CBC"): "2.16.840.1.101.3.4.1.22",
            ("192", "CFB"): "2.16.840.1.101.3.4.1.24", ("192", "GCM"): "2.16.840.1.101.3.4.1.26",
            ("256", "ECB"): "2.16.840.1.101.3.4.1.41", ("256", "CBC"): "2.16.840.1.101.3.4.1.42",
            ("256", "CFB"): "2.16.840.1.101.3.4.1.44", ("256", "GCM"): "2.16.840.1.101.3.4.1.46",
            ("256", "CCM"): "2.16.840.1.101.3.4.1.47"}
_HASHES = {  # name: (oid, classical collision bits, NIST PQC category, risk, cnsa2)
    "MD5": ("1.2.840.113549.2.5", 18, 0, "critical", "not-approved"),
    "SHA-1": ("1.3.14.3.2.26", 63, 0, "critical", "not-approved"),
    "SHA-224": ("2.16.840.1.101.3.4.2.4", 112, 1, "medium", "not-approved"),
    "SHA-256": ("2.16.840.1.101.3.4.2.1", 128, 2, "medium", "not-approved"),
    "SHA-384": ("2.16.840.1.101.3.4.2.2", 192, 4, "low", "approved"),
    "SHA-512": ("2.16.840.1.101.3.4.2.3", 256, 5, "low", "approved"),
}
_HMACS = {
    "HMAC-MD5": ("1.3.6.1.5.5.8.1.1", "MD5"), "HMAC-SHA1": ("1.2.840.113549.2.7", "SHA-1"),
    "HMAC-SHA256": ("1.2.840.113549.2.9", "SHA-256"), "HMAC-SHA384": ("1.2.840.113549.2.10", "SHA-384"),
    "HMAC-SHA512": ("1.2.840.113549.2.11", "SHA-512"),
}
_SIG_OIDS = {("MD5", "RSA"): "1.2.840.113549.1.1.4", ("SHA1", "RSA"): "1.2.840.113549.1.1.5",
             ("SHA256", "RSA"): "1.2.840.113549.1.1.11", ("SHA384", "RSA"): "1.2.840.113549.1.1.12",
             ("SHA512", "RSA"): "1.2.840.113549.1.1.13", ("SHA1", "ECDSA"): "1.2.840.10045.4.1",
             ("SHA256", "ECDSA"): "1.2.840.10045.4.3.2", ("SHA384", "ECDSA"): "1.2.840.10045.4.3.3",
             ("SHA512", "ECDSA"): "1.2.840.10045.4.3.4"}
_PQ_SIG = "ML-DSA-87 (FIPS 204) or LMS/XMSS for firmware signing"
_PQ_KEM = "ML-KEM-1024 (FIPS 203), or hybrid ECDH+ML-KEM during transition"


def _info(key):
    """Classification of one canonical algorithm key."""
    d = {"key": key, "name": key, "primitive": "unknown", "oid": None, "param": None, "curve": None, "mode": None,
         "classical": None, "qlevel": None, "qvuln": False, "threat": "none", "risk": "low",
         "cnsa2": "not-approved", "replacement": None, "functions": []}

    def shor(**kw):
        d.update(qvuln=True, qlevel=0, threat="shor", risk="high")
        d.update(kw)

    m = re.fullmatch(r"RSA(?:-(\d+))?", key)
    if m:
        bits = int(m.group(1)) if m.group(1) else None
        shor(name="RSA-%d" % bits if bits else "RSA (key size unknown)", primitive="signature",
             oid="1.2.840.113549.1.1.1", param=str(bits) if bits else None, classical=_IFC_BITS.get(bits),
             functions=["keygen", "sign", "verify"], replacement=_PQ_SIG + "; " + _PQ_KEM,
             cnsa2="transitional (CNSA 1.0)" if bits and bits >= 3072 else "not-approved")
        if bits and bits < 2048:
            d.update(risk="critical", threat="shor+classical-weak")
        return d
    m = re.fullmatch(r"DSA(?:-(\d+))?", key)
    if m:
        shor(name=key, primitive="signature", oid="1.2.840.10040.4.1", risk="critical", threat="shor+classical-weak",
             functions=["sign", "verify"], replacement=_PQ_SIG)
        return d
    m = re.fullmatch(r"(ECDSA|ECDH)(?:-(P256|P384|P521))?", key)
    if m:
        curve, bits = _CURVES.get(m.group(2), (None, None))
        sig = m.group(1) == "ECDSA"
        shor(name=key if m.group(2) else key + " (curve unknown)", curve=curve, classical=bits,
             param=m.group(2)[1:] if m.group(2) else None,
             primitive="signature" if sig else "key-agree",
             oid="1.2.840.10045.2.1" if sig else "1.3.132.1.12",
             functions=["keygen", "sign", "verify"] if sig else ["keygen", "keyderive"],
             replacement=_PQ_SIG if sig else _PQ_KEM,
             cnsa2="transitional (CNSA 1.0)" if m.group(2) == "P384" else "not-approved")
        return d
    if key in ("X25519", "Ed25519"):
        sig = key == "Ed25519"
        shor(primitive="signature" if sig else "key-agree", oid="1.3.101.112" if sig else "1.3.101.110",
             curve="Ed25519" if sig else "Curve25519", classical=128,
             functions=["sign", "verify"] if sig else ["keygen", "keyderive"], replacement=_PQ_SIG if sig else _PQ_KEM)
        return d
    m = re.fullmatch(r"DH-MODP-(\d+)", key)
    if m:
        bits = int(m.group(1))
        shor(primitive="key-agree", oid="1.2.840.10046.2.1", param=str(bits), classical=_IFC_BITS.get(bits),
             functions=["keygen", "keyderive"], replacement=_PQ_KEM,
             cnsa2="transitional (CNSA 1.0)" if bits >= 3072 else "not-approved")
        if bits < 2048:
            d.update(risk="critical", threat="shor+classical-weak")
        return d
    m = re.fullmatch(r"AES-(128|192|256)-(CBC|CTR|GCM|CFB|ECB|CCM)", key)
    if m:
        size, mode = m.groups()
        ae = mode in ("GCM", "CCM")
        d.update(primitive="ae" if ae else "block-cipher", oid=_AES_OID.get((size, mode)), param=size,
                 mode=mode.lower(), classical=int(size), qlevel={"128": 1, "192": 3, "256": 5}[size],
                 functions=["encrypt", "decrypt"] + (["tag"] if ae else []))
        if size == "256":
            d.update(cnsa2="approved")
        else:
            d.update(risk="medium", threat="grover", replacement="AES-256-GCM")
        return d
    if key in ("3DES-CBC", "DES-CBC", "RC4", "NULL"):
        d.update(primitive="stream-cipher" if key == "RC4" else "block-cipher" if key != "NULL" else "other",
                 oid={"3DES-CBC": "1.2.840.113549.3.7", "DES-CBC": "1.3.14.3.2.7"}.get(key),
                 mode="cbc" if key.endswith("CBC") else None, classical={"3DES-CBC": 112, "DES-CBC": 56}.get(key, 0),
                 qlevel=0, risk="critical", threat="classical-weak", functions=["encrypt", "decrypt"],
                 replacement="AES-256-GCM", name="NULL encryption" if key == "NULL" else key)
        return d
    if key == "ChaCha20-Poly1305":
        d.update(primitive="ae", oid="1.2.840.113549.1.9.16.3.18", classical=256, qlevel=5, risk="medium",
                 functions=["encrypt", "decrypt", "tag"], replacement="AES-256-GCM (CNSA 2.0 approved)")
        return d
    if key in _HASHES:
        oid, bits, q, risk, cnsa = _HASHES[key]
        d.update(primitive="hash", oid=oid, classical=bits, qlevel=q, risk=risk, cnsa2=cnsa, functions=["digest"],
                 threat="classical-weak" if risk == "critical" else "grover" if risk == "medium" else "none",
                 replacement=None if risk == "low" else "SHA-384 or SHA-512")
        return d
    if key in _HMACS:
        oid, base = _HMACS[key]
        _, bits, q, risk, cnsa = _HASHES[base]
        d.update(primitive="mac", oid=oid, classical=bits, qlevel=q, risk=risk, cnsa2=cnsa, functions=["tag"],
                 threat="classical-weak" if risk == "critical" else "grover" if risk == "medium" else "none",
                 replacement=None if risk == "low" else "HMAC-SHA384 or HMAC-SHA512")
        return d
    m = re.fullmatch(r"(CMAC|GMAC)-AES-(128|192|256)", key)
    if m:
        d.update(primitive="mac", param=m.group(2), classical=int(m.group(2)), functions=["tag"],
                 qlevel={"128": 1, "192": 3, "256": 5}[m.group(2)])
        if m.group(2) != "256":
            d.update(risk="medium", threat="grover", replacement=m.group(1) + "-AES-256")
        return d
    m = re.fullmatch(r"(MD5|SHA1|SHA256|SHA384|SHA512)with(RSA|ECDSA)", key)
    if m:
        hsh, alg = m.groups()
        shor(primitive="signature", oid=_SIG_OIDS.get((hsh, alg)), functions=["sign", "verify"], replacement=_PQ_SIG,
             name="%s with %s" % (hsh, alg))
        if hsh in ("MD5", "SHA1"):
            d.update(risk="critical", threat="shor+classical-weak")
        return d
    m = re.fullmatch(r"ML-KEM-(512|768|1024)", key)
    if m:
        lvl = {"512": 1, "768": 3, "1024": 5}[m.group(1)]
        d.update(primitive="kem", name="ML-KEM-%s (FIPS 203)" % m.group(1), param=m.group(1), qlevel=lvl,
                 oid={"512": "2.16.840.1.101.3.4.4.1", "768": "2.16.840.1.101.3.4.4.2",
                      "1024": "2.16.840.1.101.3.4.4.3"}[m.group(1)],
                 functions=["keygen", "encapsulate", "decapsulate"],
                 cnsa2="approved" if m.group(1) == "1024" else "not-approved (CNSA 2.0 requires ML-KEM-1024)")
        if m.group(1) == "512":
            d.update(risk="medium", threat="grover", replacement="ML-KEM-768 or ML-KEM-1024")
        return d
    m = re.fullmatch(r"(ECDH-P\d+|DH-MODP-\d+|X25519)\+(ML-KEM-\d+)", key)
    if m:
        # Hybrid (RFC 9370 additional key exchange): the session key needs BOTH the classical DH and
        # ML-KEM secrets, so a quantum attack on the DH part alone does not expose traffic.
        cl, kem = _info(m.group(1)), _info(m.group(2))
        d.update(primitive="kem", name="%s + %s hybrid" % (cl["name"], kem["name"].split(" (")[0]),
                 classical=cl["classical"], qlevel=kem["qlevel"], risk=kem["risk"], threat=kem["threat"],
                 cnsa2=kem["cnsa2"], replacement=kem["replacement"], functions=["keygen", "keyderive", "encapsulate"])
        return d
    simple = {
        "scrypt": dict(primitive="kdf", oid="1.3.6.1.4.1.11591.4.11", functions=["keyderive"], name="scrypt (type 9)"),
        "PBKDF2-SHA256": dict(primitive="kdf", oid="1.2.840.113549.1.5.12", functions=["keyderive"], name="PBKDF2-SHA256 (type 8)"),
        "MD5-crypt": dict(primitive="kdf", risk="critical", threat="classical-weak", name="MD5-crypt (type 5)",
                          replacement="scrypt (algorithm-type scrypt, type 9)"),
        "Cisco-Type4": dict(primitive="hash", risk="critical", threat="classical-weak", name="Cisco type 4 (unsalted SHA-256)",
                            replacement="scrypt (algorithm-type scrypt, type 9)"),
        "Cisco-Type7": dict(primitive="other", risk="critical", threat="classical-weak", name="Cisco type 7 (reversible)",
                            replacement="scrypt (algorithm-type scrypt, type 9)"),
        "Plaintext": dict(primitive="other", risk="critical", threat="classical-weak", name="Plaintext / no cryptography",
                          replacement="Use an encrypted, authenticated protocol"),
        "PSK": dict(primitive="other", name="Pre-shared key authentication",
                    replacement=None),
        "IKEv2-PPK": dict(primitive="other", name="IKEv2 Post-quantum Preshared Key (RFC 8784)"),
        "ML-KEM-768-X25519": dict(primitive="kem", name="ML-KEM-768 + X25519 hybrid", qlevel=3),
        "SNTRUP761-X25519": dict(primitive="kem", name="sntrup761 + X25519 hybrid", risk="medium",
                                 replacement="ML-KEM based hybrid"),
    }
    if key in simple:
        d.update(simple[key])
        if d["risk"] == "critical":
            d["qlevel"] = 0
        return d
    d.update(name="Unknown (%s)" % key, risk="medium", threat="unknown", replacement="Verify manually")
    return d


# Scoring baseline: which policy findings, compliance and target dates are judged against.
# Set with cbom_policy.baseline. Target dates per category can be overridden with cbom_policy.deadlines.
_BASELINES = {
    "cnsa2": {
        "label": "NSA CNSA 2.0 (National Security Systems)",
        "deadlines": {"classical_weak": "now", "below_baseline": "now", "kem_below_baseline": "2030",
                      "quantum_vulnerable_112": "2030", "quantum_vulnerable": "2030", "unknown": "review"},
        "basis": {
            "classical_weak": "Classically broken or weak today",
            "below_baseline": "CNSA 1.0 already requires AES-256 and SHA-384/512 for NSS; CNSA 2.0 keeps them",
            "kem_below_baseline": "CNSA 2.0 requires ML-KEM-1024; networking equipment CNSA 2.0 only by 2030",
            "quantum_vulnerable_112": "CNSA 2.0: networking equipment (routers, VPNs) and firmware signing use CNSA 2.0 "
                                      "algorithms exclusively by 2030 (new NSS acquisitions compliant from 1 Jan 2027)",
            "quantum_vulnerable": "CNSA 2.0: networking equipment (routers, VPNs) and firmware signing use CNSA 2.0 "
                                  "algorithms exclusively by 2030 (new NSS acquisitions compliant from 1 Jan 2027)",
            "unknown": "Algorithm not recognised: review manually",
        },
    },
    "nist-ir-8547": {
        "label": "NIST IR 8547 (draft) transition to PQC",
        "deadlines": {"classical_weak": "now", "below_baseline": "2030", "kem_below_baseline": "review",
                      "quantum_vulnerable_112": "2030", "quantum_vulnerable": "2035", "unknown": "review"},
        "basis": {
            "classical_weak": "Classically broken or weak today",
            "below_baseline": "112-bit security strength: deprecated after 2030",
            "kem_below_baseline": "ML-KEM-512 is allowed (category 1); IR 8547 recommends ML-KEM-768 as the default",
            "quantum_vulnerable_112": "NIST IR 8547: quantum-vulnerable algorithms at 112-bit strength (e.g. RSA-2048, "
                                      "DH-2048) deprecated after 2030, disallowed after 2035",
            "quantum_vulnerable": "NIST IR 8547: quantum-vulnerable algorithms disallowed after 2035",
            "unknown": "Algorithm not recognised: review manually",
        },
    },
}


def _baseline(policy):
    """The scoring baseline from cbom_policy.baseline (default CNSA 2.0), with any deadline overrides."""
    pol = policy or {}
    name = str(pol.get("baseline") or "cnsa2").lower()
    if name not in _BASELINES:
        raise AnsibleFilterError("cbom_policy.baseline must be one of %s, not %r" % (", ".join(_BASELINES), name))
    b = _BASELINES[name]
    return {"name": name, "label": b["label"], "basis": b["basis"],
            "deadlines": dict(b["deadlines"], **{k: str(v) for k, v in (pol.get("deadlines") or {}).items()})}


def _assess(info, base):
    """Adjust one algorithm's risk for the baseline and add compliance, target date and its basis."""
    d = dict(info)
    key, name = d.get("key") or "", base["name"]
    kem = re.search(r"ML-KEM-(512|768|1024)$", key)
    cat = None
    if name == "cnsa2":
        d["compliance"] = d["cnsa2"]
        if kem and kem.group(1) != "1024" and d["risk"] == "low":
            d.update(risk="medium", replacement="ML-KEM-1024 (FIPS 203)")
    else:
        sym = d["primitive"] in ("block-cipher", "ae", "hash", "mac")
        if d["risk"] == "critical":
            d["compliance"] = "disallowed"
        elif d["qvuln"]:
            d["compliance"] = ("deprecated after 2030, disallowed after 2035" if (d["classical"] or 112) <= 112
                               else "disallowed after 2035")
        elif sym and d["threat"] == "grover" and (d["classical"] or 0) >= 128:
            d.update(risk="low", threat="none", replacement=None, compliance="approved")
        elif sym and d["threat"] == "grover":
            d["compliance"] = "deprecated after 2030"
        elif kem:
            d["compliance"] = "approved" if kem.group(1) != "512" else "approved (category 1)"
        elif d["threat"] == "unknown":
            d["compliance"] = "review"
        elif d["risk"] == "low":
            d["compliance"] = "approved"
        else:
            d["compliance"] = "not NIST-approved"
    if d["risk"] == "critical":
        cat = "classical_weak"
    elif d["qvuln"]:
        cat = "quantum_vulnerable_112" if (d["classical"] or 112) <= 112 else "quantum_vulnerable"
    elif d["risk"] == "medium":
        cat = "unknown" if d["threat"] == "unknown" else "kem_below_baseline" if kem else "below_baseline"
    d["deadline"] = base["deadlines"].get(cat) if cat else None
    d["deadline_basis"] = base["basis"].get(cat) if cat else None
    d["baseline"] = name
    return d


def _deadline_order(value):
    """Sort key for target dates: now < years < review < none."""
    v = str(value or "")
    return (0, "") if v == "now" else (1, v) if v[:4].isdigit() else (2, v) if v else (3, "")


_SSH_HASH = {"sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512", "sha384": "SHA-384"}
_DH_GROUP = {"1": "DH-MODP-768", "2": "DH-MODP-1024", "5": "DH-MODP-1536", "14": "DH-MODP-2048",
             "15": "DH-MODP-3072", "16": "DH-MODP-4096", "17": "DH-MODP-6144", "18": "DH-MODP-8192",
             "24": "DH-MODP-2048", "19": "ECDH-P256", "20": "ECDH-P384", "21": "ECDH-P521", "31": "X25519"}
def _hybrid_key(group, kem):
    """('20', 'mlkem768') -> 'ECDH-P384+ML-KEM-768'."""
    km = re.fullmatch(r"ml-?kem-?(512|768|1024)", str(kem).lower())
    kem_key = "ML-KEM-%s" % km.group(1) if km else "UNKNOWN-KEM-%s" % kem
    return "%s+%s" % (_DH_GROUP.get(str(group), "DH-GROUP-%s" % group), kem_key)


_SSH_DH = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}


def _rsa(bits):
    return "RSA-%d" % bits if bits else "RSA"


def _resolve_ssh(tok, cat, rsa_bits):
    t = tok.lower()
    if cat == "encryption":
        m = re.match(r"aes(128|192|256)-(ctr|cbc|gcm)", t)
        if m:
            return [("AES-%s-%s" % (m.group(1), m.group(2).upper()), "cipher")]
        if t.startswith("3des"):
            return [("3DES-CBC", "cipher")]
        if t.startswith("chacha20"):
            return [("ChaCha20-Poly1305", "cipher")]
    elif cat == "mac":
        for frag, key in (("md5", "HMAC-MD5"), ("sha2-512", "HMAC-SHA512"), ("sha2-256", "HMAC-SHA256"), ("sha1", "HMAC-SHA1")):
            if frag in t:
                return [(key, "mac")]
    elif cat == "kex":
        m = re.match(r"diffie-hellman-group(\d+)-(sha1|sha256|sha512)", t)
        if m and m.group(1) in _SSH_DH:
            return [("DH-MODP-%d" % _SSH_DH[m.group(1)], "key-exchange"), (_SSH_HASH[m.group(2)], "kex-hash")]
        m = re.match(r"diffie-hellman-group-exchange-(sha1|sha256)", t)
        if m:
            return [("DH-MODP-2048", "key-exchange (min group)"), (_SSH_HASH[m.group(1)], "kex-hash")]
        m = re.match(r"ecdh-sha2-nistp(256|384|521)", t)
        if m:
            return [("ECDH-P" + m.group(1), "key-exchange"),
                    ({"256": "SHA-256", "384": "SHA-384", "521": "SHA-512"}[m.group(1)], "kex-hash")]
        if t.startswith("curve25519"):
            return [("X25519", "key-exchange"), ("SHA-256", "kex-hash")]
        if t.startswith("sntrup761x25519"):
            return [("SNTRUP761-X25519", "key-exchange"), ("SHA-512", "kex-hash")]
        if t.startswith("mlkem768x25519"):
            return [("ML-KEM-768-X25519", "key-exchange"), ("SHA-256", "kex-hash")]
    elif cat in ("hostkey", "publickey"):
        rsa = _rsa(rsa_bits if cat == "hostkey" else None)
        if t in ("ssh-rsa", "x509v3-ssh-rsa"):
            return [(rsa, "signature"), ("SHA-1", "signature-hash")]
        m = re.match(r"(?:x509v3-)?rsa(?:(\d+))?-sha2?-?(256|512)", t)
        if m:
            return [(_rsa(int(m.group(1))) if m.group(1) else rsa, "signature"), ("SHA-" + m.group(2), "signature-hash")]
        m = re.match(r"(?:x509v3-)?ecdsa-sha2-nistp(256|384|521)", t)
        if m:
            return [("ECDSA-P" + m.group(1), "signature"),
                    ({"256": "SHA-256", "384": "SHA-384", "521": "SHA-512"}[m.group(1)], "signature-hash")]
        if "ed25519" in t:
            return [("Ed25519", "signature")]
        if t == "ssh-dss":
            return [("DSA", "signature")]
    return [("UNKNOWN:" + tok, cat)]


def _resolve_tls(suite, rsa_key, curve=None):
    t = suite.lower().replace("_", "-")
    out = []
    ecdh = ("ECDH-" + curve, "key-exchange") if curve else ("ECDH-P256", "key-exchange (curve assumed)")
    if t.startswith(("tls13", "tls-aes", "tls-chacha")):
        pass
    elif t.startswith("ecdhe-ecdsa"):
        out += [ecdh, ("ECDSA", "authentication")]
    elif t.startswith("ecdhe"):
        out += [ecdh, (rsa_key, "authentication")]
    elif t.startswith("dhe"):
        out += [("DH-MODP-2048", "key-exchange (group assumed)"), (rsa_key, "authentication")]
    else:
        out += [(rsa_key, "key-transport")]
    if "3des" in t:
        out.append(("3DES-CBC", "cipher"))
    elif "rc4" in t:
        out.append(("RC4", "cipher"))
    elif "chacha20" in t:
        out.append(("ChaCha20-Poly1305", "cipher"))
    elif "null" in t:
        out.append(("NULL", "cipher"))
    else:
        m = re.search(r"aes-?(128|256)?-?(gcm|cbc|ccm)?", t)
        size = (m.group(1) if m else None) or "128"
        mode = ((m.group(2) if m else None) or ("gcm" if "gcm" in t else "cbc")).upper()
        out.append(("AES-%s-%s" % (size, mode), "cipher" if m and m.group(1) else "cipher (key size assumed 128)"))
    if t.endswith("sha384"):
        out.append(("SHA-384", "prf/mac"))
    elif t.endswith(("sha256", "sha2")):
        out.append(("SHA-256", "prf/mac"))
    elif t.endswith("sha") or "sha1" in t:
        out.append(("HMAC-SHA1", "mac"))
    return out


def _resolve_ike(field, tok):
    t = str(tok).lower()
    if field == "encr":
        m = re.match(r"aes-(cbc|gcm|ctr)-(128|192|256)", t)
        if m:
            return [("AES-%s-%s" % (m.group(2), m.group(1).upper()), "encr")]
        m = re.match(r"aes(?: (128|192|256))?$", t)  # IKEv1 'encr aes [n]'
        if m:
            return [("AES-%s-CBC" % (m.group(1) or "128"), "encr")]
        if t.startswith("3des"):
            return [("3DES-CBC", "encr")]
        if t.startswith("des"):
            return [("DES-CBC", "encr")]
    elif field in ("integ", "prf", "hash"):
        key = {"md5": "HMAC-MD5", "sha": "HMAC-SHA1", "sha1": "HMAC-SHA1", "sha256": "HMAC-SHA256",
               "sha384": "HMAC-SHA384", "sha512": "HMAC-SHA512"}.get(t)
        if key:
            return [(key, field)]
    elif field == "group":
        if t in _DH_GROUP:
            return [(_DH_GROUP[t], "ke (group %s)" % t)]
    elif field == "auth":
        key = {"pre-share": "PSK", "rsa-sig": "RSA", "rsa-encr": "RSA", "ecdsa-sig": "ECDSA"}.get(t)
        if key:
            return [(key, "auth")]
    return [("UNKNOWN:" + str(tok), field)]


def _resolve_ipsec(tok):
    parts = tok.lower().split()
    t, size = parts[0], (parts[1] if len(parts) > 1 else None)
    if t == "esp-aes":
        return [("AES-%s-CBC" % (size or "128"), "esp-encr")]
    if t == "esp-gcm":
        return [("AES-%s-GCM" % (size or "128"), "esp-encr")]
    if t == "esp-gmac":
        return [("GMAC-AES-%s" % (size or "128"), "esp-integ (no encryption)")]
    simple = {"esp-3des": "3DES-CBC", "esp-des": "DES-CBC", "esp-null": "NULL", "esp-md5-hmac": "HMAC-MD5",
              "esp-sha-hmac": "HMAC-SHA1", "esp-sha256-hmac": "HMAC-SHA256", "esp-sha384-hmac": "HMAC-SHA384",
              "esp-sha512-hmac": "HMAC-SHA512", "ah-md5-hmac": "HMAC-MD5", "ah-sha-hmac": "HMAC-SHA1",
              "ah-sha256-hmac": "HMAC-SHA256", "ah-sha384-hmac": "HMAC-SHA384", "ah-sha512-hmac": "HMAC-SHA512"}
    if t in simple:
        return [(simple[t], "esp" if t.startswith("esp") else "ah")]
    if t.startswith("comp-") or t.startswith("mode"):
        return []
    return [("UNKNOWN:" + tok, "ipsec")]


def _resolve_snmp(auth, priv):
    out = []
    a = (auth or "None").upper().replace(" ", "")
    if a in ("NONE", ""):
        out.append(("Plaintext", "no authentication"))
    elif "MD5" in a:
        out.append(("HMAC-MD5", "auth"))
    elif re.search(r"512", a):
        out.append(("HMAC-SHA512", "auth"))
    elif re.search(r"384", a):
        out.append(("HMAC-SHA384", "auth"))
    elif re.search(r"256", a):
        out.append(("HMAC-SHA256", "auth"))
    elif "SHA" in a:
        out.append(("HMAC-SHA1", "auth"))
    p = (priv or "None").upper().replace(" ", "")
    if p in ("NONE", ""):
        out.append(("Plaintext", "no privacy"))
    elif p == "DES":
        out.append(("DES-CBC", "priv"))
    elif "3DES" in p:
        out.append(("3DES-CBC", "priv"))
    else:
        m = re.search(r"AES(128|192|256)?", p)
        out.append(("AES-%s-CFB" % ((m.group(1) if m else None) or "128"), "priv") if m else ("UNKNOWN:" + priv, "priv"))
    return out


_NTP = {"md5": "MD5", "hmac-sha1": "HMAC-SHA1", "hmac-sha2-256": "HMAC-SHA256", "cmac-aes-128": "CMAC-AES-128"}
_KEYCHAIN = {"md5": "MD5", "md5-default": "MD5", "hmac-sha-1": "HMAC-SHA1", "hmac-sha-256": "HMAC-SHA256",
             "hmac-sha-384": "HMAC-SHA384", "hmac-sha-512": "HMAC-SHA512"}
_PWTYPE = {"0": "Plaintext", "4": "Cisco-Type4", "5": "MD5-crypt", "7": "Cisco-Type7", "8": "PBKDF2-SHA256", "9": "scrypt"}


def _cert_sig_key(sig):
    m = re.search(r"(MD5|SHA-?1|SHA256|SHA384|SHA512)\s*with\s*(RSA|ECDSA)", sig or "", re.I)
    if not m:
        return None
    return "%swith%s" % (m.group(1).upper().replace("-", ""), m.group(2).upper())


# ---------------------------------------------------------------------------------------
# CycloneDX 1.6 build + findings + remediation plan (report)
# ---------------------------------------------------------------------------------------


def _props(**kw):
    out = []
    for k, v in kw.items():
        if v is None or v == "" or v == []:
            continue
        for item in (v if isinstance(v, list) else [v]):
            out.append({"name": PROP_NS + k.replace("_", "-"), "value": str(item).lower() if isinstance(item, bool) else str(item)})
    return out


def _alg_component(info, ref, contexts, platform):
    ap = {"primitive": info["primitive"], "executionEnvironment": "unknown",
          "implementationPlatform": "x86_64" if (platform.get("model") or "").upper().startswith("C8000V") else "unknown",
          "certificationLevel": ["unknown"]}
    if info["param"]:
        ap["parameterSetIdentifier"] = info["param"]
    if info["curve"]:
        ap["curve"] = info["curve"]
    if info["mode"]:
        ap["mode"] = info["mode"] if info["mode"] in ("cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr") else "other"
    if info["functions"]:
        ap["cryptoFunctions"] = info["functions"]
    if info["classical"] is not None:
        ap["classicalSecurityLevel"] = info["classical"]
    if info["qlevel"] is not None:
        ap["nistQuantumSecurityLevel"] = info["qlevel"]
    cp = {"assetType": "algorithm", "algorithmProperties": ap}
    if info["oid"]:
        cp["oid"] = info["oid"]
    return {
        "type": "cryptographic-asset", "bom-ref": ref, "name": info["name"], "cryptoProperties": cp,
        "properties": _props(risk=info["risk"], quantum_vulnerable=info["qvuln"], quantum_threat=info["threat"],
                             cnsa2=info["cnsa2"], baseline=info.get("baseline"), compliance=info.get("compliance"),
                             target_date=info.get("deadline"), target_date_basis=info.get("deadline_basis"),
                             recommended_replacement=info["replacement"], used_in=contexts),
    }


def _build_host(host, data, policy, toggles):
    platform = data.get("platform") or {}
    hostname = data.get("hostname") or host
    device_ref = "device/" + _slug(host)
    algs, comps, deps, findings = {}, [], {}, []
    seen = set()
    base = _baseline(policy)
    cnsa2_base = _baseline({"baseline": "cnsa2"})
    cnsa2_gaps = []  # kept so the summary can always say whether the host meets CNSA 2.0

    def use(key, context, asset_ref, role, path="config"):
        if key.startswith("UNKNOWN:"):
            info = dict(_info("__unknown__"), name="Unknown (%s)" % key.split(":", 1)[1], key=key)
        else:
            info = _info(key)
        if _assess(info, cnsa2_base)["risk"] in ("critical", "high", "medium"):
            cnsa2_gaps.append(key)
        info = _assess(info, base)
        ref = "crypto/algorithm/" + _slug(key)
        entry = algs.setdefault(key, {"info": info, "ref": ref, "contexts": []})
        where = "%s [%s]" % (context, role) if role else context
        if where not in entry["contexts"]:
            entry["contexts"].append(where)
        deps.setdefault(asset_ref, [])
        if ref not in deps[asset_ref]:
            deps[asset_ref].append(ref)
        if info["risk"] in ("critical", "high", "medium") and (context, key) not in seen:
            seen.add((context, key))
            findings.append({"risk": info["risk"], "asset": context, "algorithm": info["name"], "role": role,
                             "quantum_vulnerable": info["qvuln"], "threat": info["threat"], "cnsa2": info["cnsa2"],
                             "compliance": info["compliance"], "target_date": info["deadline"],
                             "target_date_basis": info["deadline_basis"],
                             "replacement": info["replacement"], "remediation_path": path})
        return ref

    def protocol(ref, name, ptype, version=None, extra=None, props=None):
        pp = {"type": ptype}
        if version:
            pp["version"] = version
        pp.update(extra or {})
        comp = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp}}
        if props:
            comp["properties"] = props
        comps.append(comp)
        deps.setdefault(device_ref, []).append(ref)
        return comp

    def issue(risk, context, message, replacement, path, qv=False):
        cnsa2_gaps.append(message)
        findings.append({"risk": risk, "asset": context, "algorithm": message, "role": None, "quantum_vulnerable": qv,
                         "threat": "classical-weak", "cnsa2": "not-approved", "replacement": replacement,
                         "compliance": "not-approved", "target_date": base["deadlines"]["classical_weak"],
                         "target_date_basis": base["basis"]["classical_weak"], "remediation_path": path})

    certs_by_tp = {}
    for a in data.get("assets", []):
        if a["kind"] == "certificate":
            for tp in a.get("trustpoints", []):
                certs_by_tp.setdefault(tp, a)
    rsa_by_name = {a["name"].split(" key ", 1)[1]: a for a in data.get("assets", []) if a["kind"] == "key" and a["type"] == "rsa"}

    for a in data.get("assets", []):
        kind, proto = a["kind"], a.get("protocol")
        if kind == "protocol" and proto == "ssh":
            ref = "crypto/protocol/ssh"
            refs = []
            for cat in ("kex", "hostkey", "encryption", "mac", "publickey"):
                for tok in a["algorithms"].get(cat, []):
                    for key, role in _resolve_ssh(tok, cat, a.get("hostkey_rsa_bits")):
                        r = use(key, "SSH %s" % cat, ref, role)
                        if r not in refs:
                            refs.append(r)
            protocol(ref, "SSHv%s" % (a.get("version") or "2"), "ssh", a.get("version"), {"cryptoRefArray": refs},
                     _props(source=a.get("source"), hostkey_keypair=a.get("hostkey_keypair"),
                            hostkey_rsa_bits=a.get("hostkey_rsa_bits")))
            if a.get("version") and not str(a["version"]).startswith("2"):
                issue("critical", "SSH version", "SSHv1 enabled (version %s)" % a["version"], "ip ssh version 2", "config")
        elif kind == "protocol" and proto == "http":
            ref = "crypto/protocol/http"
            protocol(ref, "HTTP (cleartext management)", "other", None, None, _props(source=a.get("source")))
            use("Plaintext", "HTTP server", ref, "transport", "config")
        elif kind == "protocol" and proto == "tls":
            tp = a.get("trustpoint")
            cert = certs_by_tp.get(tp) if tp else None
            bits = cert.get("key_bits") if cert and cert.get("key_algorithm") == "rsaEncryption" else None
            rsa_key = _rsa(bits)
            curve = {"secp256r1": "P256", "prime256v1": "P256", "secp384r1": "P384",
                     "secp521r1": "P521"}.get((a.get("ecdhe_curve") or "").lower())
            suites = []
            for s in a.get("ciphersuites", []):
                srefs = []
                for key, role in _resolve_tls(s, rsa_key, curve):
                    r = use(key, "HTTPS (TLS)", "crypto/protocol/tls", "%s in %s" % (role, s))
                    if r not in srefs:
                        srefs.append(r)
                suites.append({"name": s, "algorithms": srefs})
            versions = a.get("versions") or ["unknown"]
            for v in versions:
                num = v.lower().replace("tlsv", "").replace("tls", "") or v
                ref = "crypto/protocol/tls-" + _slug(num)
                protocol(ref, "TLS %s (HTTPS)" % num, "tls", num, {"cipherSuites": suites},
                         _props(source=a.get("source"), trustpoint=tp, ciphersuite_configured=a.get("configured")))
                deps[ref] = sorted({r for s in suites for r in s["algorithms"]})
                if num in ("1.0", "1", "1.1"):
                    issue("critical", "HTTPS TLS version", "TLS %s enabled" % num, "ip http tls-version TLSv1.2", "config")
            if not a.get("ciphersuites"):
                issue("medium", "HTTPS cipher suites", "Cipher suites not collected / platform defaults in use",
                      "Set ip http secure-ciphersuite explicitly", "config")
            deps.pop("crypto/protocol/tls", None)
        elif kind == "protocol" and proto == "ike":
            ref = "crypto/protocol/" + _slug(a["name"])
            ctx = a["name"]
            if "transforms" in a and a.get("version") == "2":
                tt = {}
                kems = a["transforms"].get("pqc") or []
                for field, out in (("encr", "encr"), ("prf", "prf"), ("integ", "integ"), ("group", "ke")):
                    if field == "group" and kems:
                        # Hybrid ML-KEM proposal: each DH group is combined with the ML-KEM exchange. With
                        # 'optional' a peer without PQC can still negotiate the classical group alone.
                        tt[out] = [use(_hybrid_key(g, kem), ctx, ref, "ke (group %s + %s hybrid)" % (g, kem),
                                       "peer-coordinated") for g in a["transforms"].get("group", []) for kem in kems]
                        if a.get("pqc_optional"):
                            tt[out] += [use(k, ctx, ref, r + " classical fallback (pqc optional)", "peer-coordinated")
                                        for g in a["transforms"].get("group", []) for k, r in _resolve_ike("group", g)]
                        continue
                    tt[out] = [use(k, ctx, ref, r, "peer-coordinated") for tok in a["transforms"].get(field, [])
                               for k, r in _resolve_ike(field, tok)]
                protocol(ref, ctx, "ike", "2", {"ikev2TransformTypes": tt},
                         _props(source=a.get("source"), ios_default=a.get("default"),
                                pqc=" ".join(kems) or None, pqc_optional=a.get("pqc_optional") if kems else None))
            elif a.get("version") == "2":
                refs = [use(k, ctx, ref, r, "peer-coordinated") for tok in a.get("auth", []) for k, r in _resolve_ike("auth", tok)]
                protocol(ref, ctx, "ike", "2", {"cryptoRefArray": refs}, _props(source=a.get("source"), ppk=a.get("ppk")))
            else:
                tr = a["transforms"]
                refs = []
                for field in ("encr", "hash", "auth", "group"):
                    refs += [use(k, ctx, ref, r, "peer-coordinated") for k, r in _resolve_ike(field, tr[field])]
                protocol(ref, ctx, "ike", "1", {"cryptoRefArray": refs},
                         _props(source=a.get("source"), defaulted_fields=a.get("defaulted")))
                issue("medium", ctx, "IKEv1 in use", "Migrate peers to IKEv2", "peer-coordinated")
        elif kind == "protocol" and proto == "ipsec":
            ref = "crypto/protocol/ipsec-" + _slug(a["transform_set"])
            refs = [use(k, "IPsec " + a["name"], ref, r, "peer-coordinated") for tok in a["transforms"] for k, r in _resolve_ipsec(tok)]
            protocol(ref, "IPsec " + a["name"], "ipsec", None, {"cryptoRefArray": refs},
                     _props(source=a.get("source"), mode=a.get("mode"), ios_default=a.get("default")))
        elif kind == "protocol" and proto == "snmp":
            ref = "crypto/protocol/" + _slug(a["name"])
            if "communities" in a:
                refs = [use("Plaintext", "SNMPv1/v2c community", ref, "community string")]
                protocol(ref, a["name"], "other", "v2c", {"cryptoRefArray": refs}, _props(count=a["communities"]))
            else:
                refs = [use(k, a["name"], ref, r, "manual") for k, r in _resolve_snmp(a.get("auth"), a.get("priv"))]
                protocol(ref, a["name"], "other", "v3", {"cryptoRefArray": refs},
                         _props(source=a.get("source"), snmp_group=a.get("group")))
        elif kind == "protocol" and proto in ("ntp", "keychain"):
            ref = "crypto/protocol/" + _slug(a["name"])
            key = (_NTP if proto == "ntp" else _KEYCHAIN).get(a["alg"].lower(), "UNKNOWN:" + a["alg"])
            role = "no cryptographic-algorithm (protocol default, typically MD5)" if a["alg"] == "md5-default" else "auth"
            refs = [use(key, a["name"], ref, role, "manual")]
            protocol(ref, a["name"], "other", None, {"cryptoRefArray": refs}, _props(source=a.get("source")))
        elif kind == "mitigation":
            use(a["algorithm"], a["name"], device_ref, "pqc-mitigation")
        elif kind == "password":
            ref = "crypto/secret/" + _slug(a["name"])
            key = _PWTYPE.get(a["type"], "UNKNOWN:type " + a["type"])
            r = use(key, a["name"], ref, "type " + a["type"], "manual")
            comps.append({"type": "cryptographic-asset", "bom-ref": ref, "name": a["name"],
                          "cryptoProperties": {"assetType": "related-crypto-material",
                                               "relatedCryptoMaterialProperties": {"type": "password", "id": a["name"],
                                                                                   "algorithmRef": r, "state": "active"}}})
            deps.setdefault(device_ref, []).append(ref)
        elif kind == "key":
            ref = "crypto/key/%s/%s" % (a["type"], _slug(a["name"].split(" key ", 1)[1]))
            key = _rsa(a.get("bits")) if a["type"] == "rsa" else ("ECDSA-" + a["curve"] if a.get("curve") else "ECDSA")
            r = use(key, a["name"], ref, "key pair")
            rcm = {"type": "public-key", "id": a["name"].split(" key ", 1)[1], "algorithmRef": r, "state": "active"}
            if a.get("bits"):
                rcm["size"] = a["bits"]
            if a.get("generated"):
                rcm["creationDate"] = a["generated"]
            comps.append({"type": "cryptographic-asset", "bom-ref": ref, "name": a["name"],
                          "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rcm},
                          "properties": _props(usage=a.get("usage"), note="private key held on the device")})
            deps.setdefault(device_ref, []).append(ref)
        elif kind == "certificate":
            ref = "crypto/certificate/" + _slug(a["name"] + "-" + (a.get("serial") or ""))
            kref = ref + "/public-key"
            cp = {"subjectName": a.get("subject") or "", "issuerName": a.get("issuer") or "", "certificateFormat": "X.509"}
            if a.get("not_before"):
                cp["notValidBefore"] = a["not_before"]
            if a.get("not_after"):
                cp["notValidAfter"] = a["not_after"]
            if a.get("key_algorithm"):
                kalg = _rsa(a.get("key_bits")) if a["key_algorithm"] == "rsaEncryption" else \
                    "ECDSA-P%s" % a["key_bits"] if a.get("key_bits") in (256, 384, 521) else "ECDSA"
                kr = use(kalg, a["name"], kref, "subject public key")
                rcm = {"type": "public-key", "id": a["name"], "algorithmRef": kr}
                if a.get("key_bits"):
                    rcm["size"] = a["key_bits"]
                comps.append({"type": "cryptographic-asset", "bom-ref": kref, "name": a["name"] + " public key",
                              "cryptoProperties": {"assetType": "related-crypto-material",
                                                   "relatedCryptoMaterialProperties": rcm}})
                cp["subjectPublicKeyRef"] = kref
                deps.setdefault(ref, []).append(kref)
            sk = _cert_sig_key(a.get("signature_algorithm"))
            if sk:
                cp["signatureAlgorithmRef"] = use(sk, a["name"], ref, "certificate signature")
            comps.append({"type": "cryptographic-asset", "bom-ref": ref, "name": a["name"],
                          "cryptoProperties": {"assetType": "certificate", "certificateProperties": cp},
                          "properties": _props(status=a.get("status"), serial=a.get("serial"), trustpoint=a.get("trustpoints"),
                                               not_after_raw=a.get("not_after_raw") if not a.get("not_after") else None)})
            deps.setdefault(device_ref, []).append(ref)

    for key, entry in algs.items():
        comps.append(_alg_component(entry["info"], entry["ref"], entry["contexts"], platform))

    device = {"type": "device", "bom-ref": device_ref, "name": hostname, "supplier": {"name": "Cisco Systems"},
              "description": "Cisco %s router" % (platform.get("model") or "IOS-XE")}
    if platform.get("version"):
        device["version"] = platform["version"]
    device["properties"] = _props(inventory_hostname=host, os=platform.get("os"), model=platform.get("model"),
                                  serial=platform.get("serial"))
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
        "metadata": {
            "timestamp": _now(),
            "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]},
            "component": device,
            "properties": _props(collected_at=data.get("collected_at"), commands=data.get("commands_collected"),
                                 baseline=base["label"]),
        },
        "components": comps,
        "dependencies": [{"ref": r, "dependsOn": d} for r, d in deps.items() if d],
    }

    findings.sort(key=lambda f: (RISKS.index(f["risk"]), f["asset"]))
    counts = {r: sum(1 for f in findings if f["risk"] == r) for r in RISKS[:3]}
    qv = sorted({f["algorithm"] for f in findings if f["quantum_vulnerable"]})
    qv_kex = any(f["quantum_vulnerable"] and (f["role"] or "").startswith(("key-exchange", "ke ", "key-transport"))
                 for f in findings)
    priority = ("P1 - classically weak crypto, fix now" if counts["critical"] else
                "P2 - quantum harvest-now-decrypt-later exposure" if qv_kex else
                "P3 - quantum-vulnerable signatures, plan upgrade" if qv else "P4 - monitor")
    summary = {
        "host": host, "hostname": hostname, "model": platform.get("model"), "version": platform.get("version"),
        "algorithms": len(algs), "components": len(comps), "findings": counts,
        "quantum_vulnerable_algorithms": qv, "pqc_mitigations": sorted(a["name"] for a in data.get("assets", []) if a["kind"] == "mitigation"),
        "cnsa2_ready": not cnsa2_gaps,
        "baseline": base["label"], "baseline_ready": not findings,
        "next_target_date": min((f["target_date"] for f in findings if f.get("target_date")), key=_deadline_order, default=None),
        "priority": priority,
    }
    plan = _plan(host, data, policy, toggles, algs, qv)
    return {"bom": bom, "findings": findings, "summary": summary, "plan": plan}


def _plan(host, data, policy, toggles, algs, qv):
    pol = policy or {}
    base = _baseline(pol)
    actions = []

    def add(aid, title, why, path, toggle=None, atype="manual", lines=None, parents=None, **extra):
        auto = bool(toggle) and bool(toggles.get(toggle)) and atype != "manual"
        act = {"id": aid, "title": title, "why": why, "remediation_path": path, "type": atype, "auto": auto,
               "toggle": "cbom_remediate_" + toggle if toggle else None, "parents": parents or [], "lines": lines or []}
        if path in ("vendor", "firmware/hardware"):
            # Waiting on the vendor: give it the baseline's date for quantum-vulnerable crypto on network equipment
            act.update(target_date=base["deadlines"]["quantum_vulnerable_112"], baseline=base["label"])
        act.update(extra)
        actions.append(act)

    assets = data.get("assets", [])
    ssh_pol = pol.get("ssh", {})
    min_rsa = int(pol.get("rsa_min_bits", 3072))

    # Post-quantum VPN migration. When it will run automatically, it replaces the classical IKE/IPsec
    # objects, so the per-object hardening and PPK suggestions for those objects are skipped below.
    vpn_action = _pqc_vpn_action(data.get("vpn") or {}, pol, data.get("platform") or {})
    replaced = {"proposals": [], "transform_sets": [], "ikev2_profiles": [], "default": False}
    if vpn_action:
        add(**vpn_action)
        if actions[-1]["auto"]:
            replaced = vpn_action["replaces"]
    pqc_profiles = [t["ikev2_profile"] for t in (data.get("vpn") or {}).get("tunnels", []) if t.get("pqc")]

    for a in assets:
        if a["kind"] != "protocol":
            continue
        p = a["protocol"]
        if p == "ssh":
            bits = a.get("hostkey_rsa_bits")
            if not bits or bits < min_rsa:
                label, mod = ssh_pol.get("rsa_key_label", "CBOM-SSH-RSA4096"), int(ssh_pol.get("rsa_key_modulus", 4096))
                add("ssh-rsa-hostkey", "Replace SSH RSA host key (%s bits) with RSA-%d" % (bits or "unknown", mod),
                    "CNSA 1.0 requires RSA >= %d. RSA is still quantum-vulnerable; this buys classical margin only." % min_rsa,
                    "config", "ssh_rsa_key", "rsa_keygen",
                    ["crypto key generate rsa general-keys modulus %d label %s" % (mod, label), "ip ssh rsa keypair-name " + label],
                    label=label, modulus=mod)
            lines = []
            for cat in ("encryption", "mac", "kex", "hostkey", "publickey"):
                want = ssh_pol.get(cat) or []
                have = a["algorithms"].get(cat) or []
                if want and (not have or any(t not in want for t in have)):
                    lines.append("ip ssh server algorithm %s %s" % (cat, " ".join(want)))
            if a.get("version") and not str(a["version"]).startswith("2"):
                lines.insert(0, "ip ssh version 2")
            if lines:
                add("ssh-algorithms", "Restrict SSH to AES-256 / SHA-2 / P-384+ algorithms",
                    "SSH offers algorithms outside policy (e.g. AES-128, SHA-1, group14, nistp256, or user keys other than the policy's publickey list).", "config",
                    "ssh_algorithms", "config", lines)
        elif p == "http":
            add("http-cleartext", "Disable cleartext HTTP server", "ip http server sends credentials in cleartext.",
                "config", "http", "config", ["no ip http server"])
        elif p == "tls":
            hp = pol.get("https", {})
            want_v, want_c = hp.get("tls_versions") or [], hp.get("ciphersuites") or []
            bad_v = not a.get("versions") or any(v not in want_v for v in a["versions"])
            bad_c = not a.get("configured") or any(c not in want_c for c in a.get("ciphersuites", []))
            lines = []
            if want_v and bad_v:
                lines.append("ip http tls-version " + " ".join(want_v))
            if want_c and bad_c:
                lines.append("ip http secure-ciphersuite " + " ".join(want_c))
            if lines:
                add("https-tls", "Restrict HTTPS to TLS 1.2+ and AES-256-GCM/SHA-384 suites",
                    "HTTPS allows TLS versions or cipher suites outside policy.", "config", "http", "config", lines)
        elif p == "ike" and a.get("version") == "2" and "transforms" in a:
            ip = pol.get("ike", {})
            tr = a["transforms"]
            if a.get("default") and replaced["default"]:
                continue
            if a.get("default"):
                add("ikev2-default-proposal", "Replace the IOS default IKEv2 proposal with an explicit CNSA proposal",
                    "Tunnels negotiate from the built-in default proposal/policy.", "peer-coordinated",
                    suggested=["crypto ikev2 proposal CBOM-CNSA", " encryption aes-gcm-256", " prf sha384 sha512",
                               " group %s" % " ".join(str(g) for g in ip.get("groups", [20, 21])),
                               "crypto ikev2 policy CBOM-CNSA", " proposal CBOM-CNSA"])
                continue
            if a["proposal"] in replaced["proposals"]:
                continue
            gcm = tr["encr"] and all("gcm" in e.lower() for e in tr["encr"])
            want = {"encr": [ip.get("encryption_gcm", "aes-gcm-256") if gcm else ip.get("encryption_cbc", "aes-cbc-256")],
                    "prf": [str(x) for x in ip.get("prf", ["sha384", "sha512"])],
                    "group": [str(x) for x in ip.get("groups", [20, 21])]}
            if not gcm:
                want["integ"] = [str(x) for x in ip.get("integrity", ["sha384", "sha512"])]
            names = {"encr": "encryption", "integ": "integrity", "prf": "prf", "group": "group"}
            add_l, del_l = [], []
            for f, w in want.items():
                have = [str(x).lower() for x in tr.get(f, [])]
                if f == "prf" and not have and not gcm:
                    have = [str(x).lower() for x in tr.get("integ", [])]  # IOS: PRF defaults to the integrity algorithm
                # Compliant when at least one allowed value is offered and nothing outside policy is
                missing = [] if any(x in have for x in w) else [x for x in w if x not in have]
                extra = [x for x in have if x not in w]
                if missing:
                    add_l.append("%s %s" % (names[f], " ".join(missing)))
                if f == "prf" and not tr.get("prf"):
                    continue  # implicit PRF: nothing configured to remove
                del_l += ["no %s %s" % (names[f], x) for x in extra]
            if add_l or del_l:
                add("ikev2-proposal-" + _slug(a["proposal"]), "Harden IKEv2 proposal %s to CNSA 1.0 (AES-256, SHA-384+, group 20/21)" % a["proposal"],
                    "Proposal includes transforms below CNSA 1.0. Peers must accept the new proposal first.",
                    "peer-coordinated", "ike", "config", add_l + del_l, ["crypto ikev2 proposal " + a["proposal"]])
        elif p == "ike" and a.get("version") == "2" and not a.get("ppk") and (
                a["name"].split()[-1] in pqc_profiles or a["name"].split()[-1] in replaced["ikev2_profiles"]):
            continue  # already protected by hybrid ML-KEM, or replaced by the PQC VPN migration
        elif p == "ike" and a.get("version") == "2" and not a.get("ppk"):
            add("ikev2-ppk-" + _slug(a["name"]), "Add RFC 8784 post-quantum preshared keys (PPK) to %s" % a["name"],
                "IKEv2 key exchange is (EC)DH and therefore quantum-vulnerable (harvest-now-decrypt-later). "
                "PPK mixes a symmetric key into the IKE SA keys. Check PPK/SKIP support for your IOS-XE release.",
                "peer-coordinated", suggested=["crypto ikev2 keyring <KEYRING>", " peer <PEER>",
                                               "  ppk manual id <PPK-ID> key <PPK-SECRET>",
                                               "crypto ikev2 profile %s" % a["name"].split()[-1], " keyring ppk <KEYRING>"])
        elif p == "ike" and a.get("version") == "1":
            add("ikev1-" + _slug(a["name"]), "Migrate %s peers to IKEv2" % a["name"],
                "IKEv1 is deprecated (RFC 9395); defaulted fields: %s" % (", ".join(a.get("defaulted") or []) or "none"),
                "peer-coordinated")
        elif p == "ipsec":
            weak = [t for t in a["transforms"] for k, _ in _resolve_ipsec(t)
                    if _assess(_info(k), base)["risk"] != "low" or k.startswith("UNKNOWN:")]
            if not weak:
                continue
            if a["transform_set"] in replaced["transform_sets"] or (a.get("default") and replaced["default"]):
                continue
            new = pol.get("ipsec_transform", "esp-gcm 256")
            if a.get("default"):
                add("ipsec-default-ts", "Configure an explicit IPsec transform-set (%s)" % new,
                    "IOS default transform sets (esp-aes/esp-3des + esp-sha-hmac) are in use.", "peer-coordinated",
                    suggested=["crypto ipsec transform-set CBOM-CNSA " + new, " mode tunnel"])
                continue
            line = "crypto ipsec transform-set %s %s" % (a["transform_set"], new)
            add("ipsec-ts-" + _slug(a["transform_set"]), "Change transform-set %s to %s" % (a["transform_set"], new),
                "Weak transforms: %s" % ", ".join(weak), "peer-coordinated", "ipsec", "config",
                ["mode " + a["mode"]] if a.get("mode") else [line], [line] if a.get("mode") else [])
        elif p == "snmp":
            if "communities" in a:
                add("snmp-communities", "Remove SNMPv1/v2c communities (%d)" % a["communities"],
                    "Community strings are sent in cleartext.", "manual",
                    suggested=["no snmp-server community <COMMUNITY>"])
            elif any(_assess(_info(k), base)["risk"] != "low" for k, _ in _resolve_snmp(a.get("auth"), a.get("priv"))):
                add("snmp-" + _slug(a["user"]), "Move SNMPv3 user %s to SHA-2 auth and AES-256 privacy" % a["user"],
                    "auth=%s priv=%s" % (a.get("auth"), a.get("priv")), "manual",
                    suggested=["snmp-server user %s %s v3 auth sha-2 256 <AUTH-PASS> priv aes 256 <PRIV-PASS>"
                               % (a["user"], a.get("group") or "<GROUP>"), "(verify keywords with 'snmp-server user ?')"])
        elif p == "ntp" and _NTP.get(a["alg"].lower()) not in ("HMAC-SHA256",):
            add("ntp-key-" + a["key_id"], "Move NTP key %s from %s to hmac-sha2-256" % (a["key_id"], a["alg"]),
                "NTP servers/peers must be re-keyed together.", "manual",
                suggested=["ntp authentication-key %s hmac-sha2-256 <KEY>" % a["key_id"]])
        elif p == "keychain" and _KEYCHAIN.get(a["alg"].lower()) not in ("HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512"):
            add("keychain-%s-%s" % (_slug(a["chain"]), a["key_id"]), "Use HMAC-SHA-256+ in %s" % a["name"],
                "Routing protocol neighbors must change together.", "manual",
                suggested=["key chain " + a["chain"], " key " + a["key_id"], "  cryptographic-algorithm hmac-sha-256"])

    for a in assets:
        if a["kind"] == "password" and a["type"] not in ("8", "9"):
            aid = "secret-" + _slug(a["name"])
            why = "Stored as type %s (%s)." % (a["type"], _info(_PWTYPE.get(a["type"], "")).get("name"))
            if a["context"] == "username password":
                # IOS won't add a secret while the user has a password ("Can not have both a user password
                # and a user secret"), so the user has to be removed and re-created. Left manual: done over
                # the login being changed, a failed re-create would lock that login out.
                priv = " privilege %s" % a["privilege"] if a.get("privilege") else ""
                add(aid, "Re-hash %s with scrypt (type 9)" % a["name"],
                    why + " IOS rejects adding a secret while the password exists, so remove and re-create the user "
                    "from a second session (or console) and test a new login before closing it. Type 0 users are "
                    "re-created automatically by discovery (cbom_discover_fix_user_secrets).", "manual",
                    suggested=["no username " + a["user"],
                               "username %s%s algorithm-type scrypt secret <PASSWORD>" % (a["user"], priv)])
                continue
            sug = {"enable secret": "enable algorithm-type scrypt secret <PASSWORD>",
                   "enable password": "no enable password  (use enable algorithm-type scrypt secret)",
                   "username secret": "username %s algorithm-type scrypt secret <PASSWORD>" % a.get("user"),
                   "username password": "username %s algorithm-type scrypt secret <PASSWORD>" % a.get("user"),
                   "line password": "%s / no password / login local (or AAA)" % a.get("line")}.get(a["context"])
            add(aid, "Re-hash %s with scrypt (type 9)" % a["name"], why, "manual", suggested=[sug] if sug else [])
        elif a["kind"] == "certificate":
            sk = _cert_sig_key(a.get("signature_algorithm")) or ""
            weak_key = a.get("key_algorithm") == "rsaEncryption" and (a.get("key_bits") or 0) < min_rsa
            if weak_key or sk.startswith(("SHA1", "MD5")):
                tp = (a.get("trustpoints") or ["<TRUSTPOINT>"])[0]
                aid = "cert-" + _slug(tp + "-" + (a.get("serial") or ""))
                detail = "Key %s %s bits, signature %s." % (a.get("key_algorithm"), a.get("key_bits"), a.get("signature_algorithm"))
                is_ca = str(a.get("name", "")).startswith("CA Certificate")
                if is_ca and "cisco" in (a.get("issuer") or "").lower():
                    add(aid, "Keep Cisco's built-in %s (%s): it can't be re-enrolled" % (a["name"], a.get("issuer")),
                        detail + " This is a Cisco trust anchor shipped with IOS-XE (SLA-TrustPoint is used by Smart "
                        "Licensing). The router can't re-enroll or re-key it, and removing it breaks the features "
                        "that rely on it. Cisco replaces it through software updates: track it under the "
                        "firmware/hardware action.", "vendor")
                elif is_ca:
                    add(aid, "Replace CA certificate %s with one from a CA using RSA-%d+ or P-384 and SHA-384" % (a["name"], min_rsa),
                        detail + " A CA certificate can't be re-enrolled from the router: the CA operator has to "
                        "issue a stronger CA certificate, then the trustpoint is re-authenticated.", "manual",
                        suggested=["crypto pki trustpoint " + tp, "crypto pki authenticate " + tp])
                else:
                    add(aid, "Re-enroll %s with RSA-%d+ or P-384 and SHA-384" % (a["name"], min_rsa), detail,
                        "manual", suggested=["crypto pki trustpoint " + tp, " rsakeypair %s %d" % (tp, max(min_rsa, 4096)),
                                             " hash sha384", "crypto pki enroll " + tp])

    # RSA keys nothing uses any more (typically the <hostname>.<domain> key SSH used before it moved
    # to the CBOM key). Only planned when SSH is known to use a named key after remediation, and
    # never for a key a trustpoint uses. cbom_remediate re-checks 'show ip ssh' before deleting.
    ssh_a = next((a for a in assets if a["kind"] == "protocol" and a["protocol"] == "ssh"), None)
    hostkey_act = next((x for x in actions if x["id"] == "ssh-rsa-hostkey"), None)
    ssh_key = (hostkey_act["label"] if hostkey_act and hostkey_act["auto"]
               else None if hostkey_act else (ssh_a or {}).get("hostkey_keypair"))
    if ssh_key:
        tps = data.get("trustpoints") or []
        used = {ssh_key} | {t["name"] for t in tps} | {t["rsakeypair"] for t in tps if t.get("rsakeypair")}
        for a in assets:
            if a["kind"] == "key" and a.get("type") == "rsa" and a["name"].split(" ", 2)[-1] not in used:
                kname = a["name"].split(" ", 2)[-1]
                if kname.endswith(".server"):
                    continue
                add("rsa-key-unused-" + _slug(kname), "Delete unused RSA key %s (%s bits)" % (kname, a.get("bits") or "?"),
                    "Not used by SSH (which uses %s) or by any trustpoint. Deleting a key can't be undone, so it "
                    "is the last change and only runs if 'show ip ssh' confirms SSH uses another key." % ssh_key,
                    "config", "unused_keys", "key_zeroize", ["crypto key zeroize rsa " + kname], label=kname)

    if qv:
        pf = data.get("platform") or {}
        add("pqc-platform", "Plan PQC firmware/hardware path for quantum-vulnerable asymmetric crypto",
            "In use: %s. No IOS-XE %s configuration removes RSA/ECDSA/ECDH/DH today. Track Cisco PQC support "
            "(ML-KEM key exchange, ML-DSA/LMS-signed images) for the %s and schedule upgrades or refreshes "
            "against CNSA 2.0 (new NSS acquisitions CNSA 2.0 compliant from 1 January 2027; networking equipment and "
            "software/firmware signing exclusive by 2030; operating systems, web/cloud services and traditional IT "
            "by 2033) and NIST IR 8547 "
            "(deprecate 2030, disallow 2035)." % (", ".join(qv), pf.get("version") or "", pf.get("model") or "platform"),
            "firmware/hardware")
    return actions


PQC_PSK_TOKEN = "__PQC_PSK__"
_PQC_VPN_DEFAULTS = {
    "proposal": "PQC-PROP", "policy": "PQC-POL", "keyring": "PQC-KEYS", "ikev2_profile": "PQC-PROF",
    "transform_set": "PQC-TS", "ipsec_profile": "PQC-IPSEC-PROF",
    "encryption": ["aes-cbc-256"], "integrity": ["sha512"], "group": [20], "pqc": "mlkem1024", "pqc_optional": False,
    "esp": "esp-gcm 256", "pfs": True, "pfs_group": "", "fragmentation_mtu": 1200, "remove_legacy": True,
}


def _pqc_vpn_action(vpn, pol, platform=None):
    """Plan the move of every IPsec tunnel to hybrid ML-KEM IKEv2 (None when already post-quantum).

    The result is one action per router with ordered config 'steps' (applied by cbom_remediate),
    flattened 'lines' for the approver, and the legacy objects it 'replaces'. The pre-shared key is
    written as PQC_PSK_TOKEN and substituted from cbom_pqc_vpn_psk at apply time, so it never
    appears in the plan, the reports or the workflow artifacts.
    """
    cfg = dict(_PQC_VPN_DEFAULTS, **(pol.get("pqc_vpn") or {}))
    lst = lambda v: [str(x) for x in (v if isinstance(v, list) else [v])]  # noqa: E731
    proposals = vpn.get("proposals", {})
    want_kems = set(lst(cfg["pqc"]))

    def compliant(name):
        # Every KEM offered must be one the policy asks for (CNSA 2.0: ML-KEM-1024 only), and PQC must
        # be mandatory unless the policy itself allows 'optional'.
        p = proposals.get(name, {})
        return bool(p.get("pqc")) and set(p["pqc"]) <= want_kems and (cfg.get("pqc_optional") or not p.get("pqc_optional"))

    tunnels = [t for t in vpn.get("tunnels", []) if not (t.get("proposals") and all(compliant(x) for x in t["proposals"]))]
    if not tunnels:
        return None
    new = {k: cfg[k] for k in ("proposal", "policy", "keyring", "ikev2_profile", "transform_set", "ipsec_profile")}
    secret, steps = [], []
    peers = []
    for t in tunnels:
        if t.get("destination") and t["destination"] not in [p[1] for p in peers]:
            peers.append((t.get("peer_name") or "PEER-" + t["destination"].replace(".", "-"), t["destination"]))
    for name, addr in peers:
        secret.append({"parents": ["crypto ikev2 keyring " + new["keyring"], "peer " + name],
                       "lines": ["address " + addr, "pre-shared-key local " + PQC_PSK_TOKEN,
                                 "pre-shared-key remote " + PQC_PSK_TOKEN]})
    if cfg.get("fragmentation_mtu"):
        # ML-KEM adds ~1.1-1.5 KB to IKE_SA_INIT/IKE_INTERMEDIATE; fragment instead of relying on IP fragments
        steps.append({"parents": [], "lines": ["crypto ikev2 fragmentation mtu %s" % cfg["fragmentation_mtu"]]})
    # An existing proposal with this name may already carry another KEM (e.g. ML-KEM-768): clear it first
    old_kems = proposals.get(new["proposal"], {}).get("pqc") or []
    steps.append({"parents": ["crypto ikev2 proposal " + new["proposal"]],
                  "lines": (["no pqc"] if old_kems and set(old_kems) != want_kems else []) + [
                            "encryption " + " ".join(lst(cfg["encryption"])),
                            "integrity " + " ".join(lst(cfg["integrity"])),
                            "group " + " ".join(lst(cfg["group"])),
                            "pqc %s%s" % (" ".join(lst(cfg["pqc"])), " optional" if cfg.get("pqc_optional") else "")]})
    steps.append({"parents": ["crypto ikev2 profile " + new["ikev2_profile"]],
                  "lines": ["match identity remote address %s 255.255.255.255" % addr for _, addr in peers]
                  + ["authentication remote pre-share", "authentication local pre-share",
                     "keyring local " + new["keyring"]]})
    steps.append({"parents": ["crypto ipsec transform-set %s %s" % (new["transform_set"], cfg["esp"])],
                  "lines": ["mode tunnel"]})
    ipsec_lines = ["set transform-set " + new["transform_set"], "set ikev2-profile " + new["ikev2_profile"]]
    if cfg.get("pfs"):
        ipsec_lines.append("set pfs" + (" " + str(cfg["pfs_group"]) if cfg.get("pfs_group") else ""))
    steps.append({"parents": ["crypto ipsec profile " + new["ipsec_profile"]], "lines": ipsec_lines})
    steps.append({"parents": ["crypto ikev2 policy " + new["policy"]],
                  "lines": ["match fvrf any", "proposal " + new["proposal"]]})
    for t in tunnels:
        if t["ipsec_profile"] != new["ipsec_profile"]:
            steps.append({"parents": ["interface " + t["interface"]],
                          "lines": ["no tunnel protection ipsec profile " + t["ipsec_profile"],
                                    "tunnel protection ipsec profile " + new["ipsec_profile"]]})

    # Legacy objects to remove once nothing else references them
    has_maps = bool(vpn.get("crypto_map_refs", {}).get("transform_sets") or vpn.get("crypto_map_refs", {}).get("ikev2_profiles"))
    classical = lambda x: not compliant(x)  # noqa: E731  (classical, or a KEM the policy doesn't allow)
    # Policies are global: leaving a classical one would let IKE fall back to it. Keep them when crypto
    # maps exist, because those VPNs aren't migrated by this action.
    rm_pol = [] if has_maps else [p for p in vpn.get("policies", []) if p["name"] != new["policy"]
                                  and any(classical(x) for x in p["proposals"])]
    kept_pol = [p for p in vpn.get("policies", []) if p not in rm_pol]
    rm_prop = sorted({x for p in rm_pol for x in p["proposals"] if classical(x) and x != new["proposal"]}
                     - {x for p in kept_pol for x in p["proposals"]})
    ipsec_profiles = vpn.get("ipsec_profiles", {})
    rm_ipsec = sorted({t["ipsec_profile"] for t in tunnels} - {new["ipsec_profile"]})
    kept_ipsec = [v for k, v in ipsec_profiles.items() if k not in rm_ipsec]
    refs = vpn.get("crypto_map_refs", {})
    rm_ts = sorted({x for k in rm_ipsec for x in ipsec_profiles.get(k, {}).get("transform_sets", [])}
                   - {x for v in kept_ipsec for x in v["transform_sets"]} - set(refs.get("transform_sets", []))
                   - {new["transform_set"]})
    rm_ikp = sorted({ipsec_profiles.get(k, {}).get("ikev2_profile") for k in rm_ipsec} - {None}
                    - {v["ikev2_profile"] for v in kept_ipsec} - set(refs.get("ikev2_profiles", []))
                    - {new["ikev2_profile"]})
    ike_profiles = vpn.get("ikev2_profiles", {})
    rm_kr = sorted({ike_profiles.get(k, {}).get("keyring") for k in rm_ikp} - {None}
                   - {v["keyring"] for k, v in ike_profiles.items() if k not in rm_ikp} - {new["keyring"]})
    removals = (["no crypto ikev2 policy " + p["name"] for p in rm_pol]
                + ["no crypto ipsec profile " + x for x in rm_ipsec]
                + ["no crypto ipsec transform-set " + x for x in rm_ts]
                + ["no crypto ikev2 profile " + x for x in rm_ikp]
                + ["no crypto ikev2 keyring " + x for x in rm_kr]
                + ["no crypto ikev2 proposal " + x for x in rm_prop])
    if cfg.get("remove_legacy") and removals:
        steps.append({"parents": [], "lines": removals})

    display = []
    for st in secret + steps:
        display += ["%s%s" % (" " * i, p) for i, p in enumerate(st["parents"])]
        display += ["%s%s" % (" " * len(st["parents"]), x) for x in st["lines"]]
    display.append("! then re-key the tunnels: clear crypto session")
    names = ", ".join(t["interface"] for t in tunnels)
    offered = sorted({x for t in tunnels for x in t.get("proposals", [])}) or ["IOS default proposal"]
    kem = "/".join(k.upper().replace("MLKEM", "ML-KEM-") for k in lst(cfg["pqc"]))
    upgrade = [t["interface"] for t in tunnels if t.get("kems")]
    return {
        "aid": "pqc-vpn",
        "title": "Migrate the IPsec VPN (%s) to hybrid post-quantum IKEv2: %s + DH group %s, ESP %s" % (
            names, kem, "/".join(lst(cfg["group"])), cfg["esp"]),
        "why": ("IKEv2 on %s offers %s (proposals: %s), but the policy asks for %s only (CNSA 2.0 requires "
                "ML-KEM-1024). " % (", ".join(upgrade), "/".join(sorted({k.upper().replace("MLKEM", "ML-KEM-") for t in tunnels for k in t.get("kems", [])})),
                                     ", ".join(offered), kem) if upgrade and len(upgrade) == len(tunnels) else
                "IKEv2 on %s negotiates only classical (EC)DH (offered proposals: %s), so recorded traffic can be "
                "decrypted later by a quantum computer (harvest-now-decrypt-later). " % (names, ", ".join(offered)))
               + "Both tunnel ends must be migrated together: the tunnel is down until the peer has the same proposal. "
               "The pre-shared key comes from cbom_pqc_vpn_psk at apply time and is not stored in the plan."
               + (" WARNING: IKEv2 PQC is only supported on Cisco 8000 Series Secure Routers (IOS XE 26.1+). "
                  "This %s will drop the pqc line, so the tunnel ends up with classical DH only, and a peer that "
                  "does support PQC won't be able to bring the tunnel up with it." % (platform or {}).get("model")
                  if str((platform or {}).get("model") or "").upper().startswith("C8000V") else ""),
        "path": "peer-coordinated", "toggle": "pqc_vpn", "atype": "pqc_vpn", "lines": display,
        "secret_steps": secret, "steps": steps, "exec_after": ["clear crypto session"],
        # cbom_remediate reads this proposal back: IOS-XE takes 'pqc ...' with only a warning and drops it
        # on platforms without IKEv2 PQC support
        "proposal": new["proposal"], "pqc": cfg["pqc"],
        "tunnels": [{"interface": t["interface"], "destination": t["destination"], "peer_address": t.get("peer_address")}
                    for t in tunnels],
        "replaces": {"proposals": rm_prop if cfg.get("remove_legacy") else [],
                     "transform_sets": rm_ts + [x for t in tunnels for x in t.get("transform_sets", [])],
                     "ikev2_profiles": rm_ikp + [t["ikev2_profile"] for t in tunnels if t.get("ikev2_profile")],
                     "default": not vpn.get("policies")},
    }


def build_reports(discovery, policy=None, toggles=None):
    """Build per-host CBOMs, findings, summaries and remediation plans."""
    if not isinstance(discovery, dict) or not discovery:
        raise AnsibleFilterError("cbom_build expects a non-empty dict of {host: discovery}")
    t = {}
    for k, v in (toggles or {}).items():
        t[k] = v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")
    hosts = {h: _build_host(h, d, policy or {}, t) for h, d in sorted(discovery.items()) if d}
    totals = {r: sum(x["summary"]["findings"][r] for x in hosts.values()) for r in RISKS[:3]}
    return {
        "generated_at": _now(), "spec_version": "1.6", "toggles": t,
        "hosts": hosts,
        "fleet": {"hosts": [x["summary"] for x in hosts.values()], "totals": totals,
                  "auto_actions": sum(1 for x in hosts.values() for a in x["plan"] if a["auto"]),
                  "manual_actions": sum(1 for x in hosts.values() for a in x["plan"] if not a["auto"])},
    }


class FilterModule(object):
    def filters(self):
        return {"cbom_parse_ios": parse_ios, "cbom_build": build_reports}
