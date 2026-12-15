#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Re-create a Cisco IOS-XE local user with an scrypt (type 9) secret in one config session."""
from __future__ import absolute_import, division, print_function
__metaclass__ = type

DOCUMENTATION = r"""
module: cbom_recreate_user
short_description: Re-create an IOS-XE local user with an scrypt secret, keeping the same password
description:
  - IOS won't add a secret to a user that has a password ("Can not have both a user password and a user
    secret"), and C(no username) asks C([confirm]). C(ios_config) can't answer prompts, and separate
    C(cli_command) tasks don't share config mode (network_cli sends C(end) before each task).
  - This module sends C(configure terminal), C(no username NAME) (answering the prompt),
    C(username NAME [privilege N] algorithm-type scrypt secret PASSWORD) and C(end) through the
    cliconf C(edit_config) call, in one session.
  - If the re-create fails, C(original_line) is sent in the same session to put the user back.
options:
  name: {description: Username., required: true, type: str}
  password: {description: Current (plaintext) password, re-used for the secret., required: true, type: str, no_log: true}
  privilege: {description: Privilege level to keep., type: str}
  original_line: {description: The user's current running-config line, used to restore it., required: true, type: str, no_log: true}
  confirm_answer: {description: Answer to the C([confirm]) prompt., type: str, default: "y"}
"""

import re

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.connection import Connection, ConnectionError


def main():
    module = AnsibleModule(
        argument_spec=dict(
            name=dict(type="str", required=True),
            password=dict(type="str", required=True, no_log=True),
            privilege=dict(type="str"),
            original_line=dict(type="str", required=True, no_log=True),
            confirm_answer=dict(type="str", default="y"),
        ),
        supports_check_mode=True,
    )
    p = module.params
    if module.check_mode:
        module.exit_json(changed=True)

    pw = p["password"]

    def mask(text):
        return str(text).replace(pw, "********") if pw else str(text)

    conn = Connection(module._socket_path)
    priv = " privilege %s" % p["privilege"] if p["privilege"] else ""
    candidate = [
        {"command": "no username %s" % p["name"], "prompt": r"\[confirm\]", "answer": p["confirm_answer"]},
        "username %s%s algorithm-type scrypt secret %s" % (p["name"], priv, pw),
    ]
    try:
        conn.edit_config(candidate=candidate)
    except ConnectionError as exc:
        error = mask(exc)
        try:
            conn.edit_config(candidate=[p["original_line"]])
            restored = True
        except ConnectionError as exc2:
            restored = False
            error += " | restore failed: " + mask(exc2)
        module.fail_json(msg="Could not re-create %s with an scrypt secret: %s" % (p["name"], error), restored=restored)

    out = conn.get("show running-config | include ^username %s " % p["name"])
    line = next((ln for ln in str(out).splitlines() if ln.startswith("username %s " % p["name"])), "")
    if not re.search(r" secret 9 ", line):
        # The user exists but not as type 9: put the original back rather than leave it half-changed
        restored = False
        try:
            if not line:
                conn.edit_config(candidate=[p["original_line"]])
                restored = True
        except ConnectionError:
            pass
        module.fail_json(msg="%s was not re-created with an scrypt (type 9) secret" % p["name"], restored=restored)
    module.exit_json(changed=True, msg="%s now has an scrypt (type 9) secret" % p["name"])


if __name__ == "__main__":
    main()
