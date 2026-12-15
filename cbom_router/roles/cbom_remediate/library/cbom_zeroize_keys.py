#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Delete (zeroize) named RSA key pairs on Cisco IOS-XE in one config session."""
from __future__ import absolute_import, division, print_function
__metaclass__ = type

DOCUMENTATION = r"""
module: cbom_zeroize_keys
short_description: Delete named RSA key pairs on IOS-XE, answering the yes/no prompt
description:
  - C(crypto key zeroize rsa NAME) is a config-mode command that asks
    C(Do you really want to remove these keys? [yes/no]). C(ios_config) can't answer prompts, and separate
    C(cli_command) tasks don't share config mode (network_cli sends C(end) before each task).
  - This module sends C(configure terminal), one C(crypto key zeroize rsa NAME) per key (answering the
    prompt) and C(end) through the cliconf C(edit_config) call, then checks each key is gone.
  - Deleting a key can't be undone. The caller decides which keys are safe to delete.
options:
  labels: {description: RSA key pair names to delete., required: true, type: list, elements: str}
  answer: {description: Answer to the yes/no prompt., type: str, default: "yes"}
"""

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.connection import Connection, ConnectionError


def _exists(conn, label):
    out = str(conn.get("show crypto key mypubkey rsa %s" % label))
    return "Key name: %s" % label in out


def main():
    module = AnsibleModule(
        argument_spec=dict(
            labels=dict(type="list", elements="str", required=True),
            answer=dict(type="str", default="yes"),
        ),
        supports_check_mode=True,
    )
    labels = [x for x in module.params["labels"] if x]
    if not labels:
        module.exit_json(changed=False, deleted=[], msg="No keys to delete")
    if module.check_mode:
        module.exit_json(changed=True, deleted=labels)

    conn = Connection(module._socket_path)
    present = [x for x in labels if _exists(conn, x)]
    if not present:
        module.exit_json(changed=False, deleted=[], msg="Keys already absent: %s" % ", ".join(labels))

    candidate = [{"command": "crypto key zeroize rsa %s" % x, "prompt": r"\[yes/no\]", "answer": module.params["answer"]}
                 for x in present]
    try:
        conn.edit_config(candidate=candidate)
    except ConnectionError as exc:
        module.fail_json(msg="crypto key zeroize failed: %s" % exc,
                         remaining=[x for x in present if _exists(conn, x)])

    remaining = [x for x in present if _exists(conn, x)]
    deleted = [x for x in present if x not in remaining]
    if remaining:
        module.fail_json(msg="Still present after zeroize: %s" % ", ".join(remaining), deleted=deleted, remaining=remaining,
                         changed=bool(deleted))
    module.exit_json(changed=True, deleted=deleted, msg="Deleted RSA keys: %s" % ", ".join(deleted))


if __name__ == "__main__":
    main()
