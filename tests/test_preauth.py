#!/usr/bin/env python3
#
# SPDX-License-Identifier: GPL-2.0-with-classpath-exception
#
# Copyright (c) 2023 Cisco Systems, Inc. and/or its affiliates
# All rights reserved.
#
# test_preauth.py
#
# Tests for the structured preauth API, duo_preauth(), via lib/testpreauth
# against mockduo.py.
#

import os
import subprocess
import unittest

from mockduo import (
    IKEY,
    SKEY,
    SP_ENROLL_URL,
    VERIFIED_PUSH_CODE,
    VERIFIED_PUSH_TXID,
)
from mockduo_context import MockDuo, NORMAL_CERT
from paths import topbuilddir

TESTDIR = os.path.realpath(os.path.dirname(__file__))
TESTPREAUTH = os.path.join(topbuilddir, "lib", "testpreauth")
CAFILE = os.path.join(TESTDIR, "certs", "mockduo-ca.pem")
MOCK_HOST = "localhost:4443"
# Nothing listens here, so every request fails to connect
DEAD_HOST = "127.0.0.1:1"


def run_preauth(username, failmode="safe", host=MOCK_HOST, env=None):
    """Run testpreauth; return (dict of key=value output, full output)."""
    full_env = {
        "PATH": os.environ.get("PATH", ""),
        "DUO_API_HOST": host,
        "DUO_IKEY": IKEY,
        "DUO_SKEY": SKEY.decode("utf-8"),
        "DUO_CAFILE": CAFILE,
    }
    full_env.update(env or {})
    proc = subprocess.run(
        [TESTPREAUTH, username, failmode],
        env=full_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=60,
    )
    out = proc.stdout.decode("utf-8", "replace")
    err = proc.stderr.decode("utf-8", "replace")
    if proc.returncode != 0:
        raise AssertionError(
            "testpreauth exited {0}\nstdout:\n{1}\nstderr:\n{2}".format(
                proc.returncode, out, err))
    fields = {}
    for line in out.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key] = value
    return fields, out + err


class TestPreauthMock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mockduo = MockDuo(NORMAL_CERT)
        cls.mockduo.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.mockduo.__exit__(None, None, None)

    def assertNoConv(self, fields):
        # duo_preauth() must never drive the text UI
        self.assertEqual(fields["conv_calls"], "0")

    def test_allow(self):
        fields, _ = run_preauth("sp-allow")
        self.assertEqual(fields["ret"], "DUO_OK")
        self.assertEqual(fields["result"], "ALLOW")
        self.assertEqual(fields["status_msg"], "Allowing unknown user")
        self.assertEqual(fields["n_devices"], "0")
        self.assertEqual(fields["enroll_portal_url"], "(null)")
        self.assertNoConv(fields)

    def test_deny(self):
        fields, _ = run_preauth("sp-deny")
        self.assertEqual(fields["ret"], "DUO_OK")
        self.assertEqual(fields["result"], "DENY")
        self.assertEqual(fields["status_msg"], "Your account is disabled")
        self.assertNoConv(fields)

    def test_auth_device_list(self):
        fields, _ = run_preauth("sp-auth")
        self.assertEqual(fields["ret"], "DUO_OK")
        self.assertEqual(fields["result"], "AUTH")
        self.assertEqual(fields["status_msg"], "Account is active")
        self.assertEqual(fields["n_devices"], "3")
        self.assertEqual(fields["devices"], "set")
        self.assertEqual(
            fields["device0"],
            "DPFZRS9FB0D46QFTM891|iOS (XXX-XXX-0100)|phone|"
            "auto,push,sms,phone,mobile_otp|default=1")
        # Unknown capabilities are ignored; only the first "auto" device is
        # the default
        self.assertEqual(
            fields["device1"],
            "DPFZRS9FB0D46QFTM892|Landline (XXX-XXX-0200)|phone|"
            "auto,sms,phone|default=0")
        # Token: display_name falls back to "name", no capabilities
        self.assertEqual(
            fields["device2"], "DHEKH0JJIYC1LX3AZWO4|0|token||default=0")
        self.assertEqual(fields["txid"], "(null)")
        self.assertEqual(fields["verification_code"], "(null)")
        self.assertEqual(fields["verification_code_expiration"], "0")
        self.assertNoConv(fields)

    def test_auth_no_devices(self):
        fields, _ = run_preauth("sp-auth-no-devices")
        self.assertEqual(fields["ret"], "DUO_OK")
        self.assertEqual(fields["result"], "AUTH")
        self.assertEqual(fields["n_devices"], "0")
        self.assertEqual(fields["devices"], "NULL")

    def test_auth_all_devices_malformed(self):
        fields, _ = run_preauth("sp-auth-all-malformed")
        self.assertEqual(fields["ret"], "DUO_OK")
        self.assertEqual(fields["n_devices"], "0")
        self.assertEqual(fields["devices"], "NULL")

    def test_auth_malformed_devices(self):
        fields, out = run_preauth("sp-auth-malformed")
        self.assertEqual(fields["ret"], "DUO_OK")
        self.assertEqual(fields["result"], "AUTH")
        # Non-objects and entries without a device ID are skipped; control
        # characters in display strings are replaced; non-string
        # capabilities are ignored
        self.assertEqual(fields["n_devices"], "1")
        self.assertEqual(
            fields["device0"], "DPESCAPE|Evil?]0;PWNED? phone|(null)|push|default=0")
        self.assertNotIn("\x1b", out)

    def test_enroll(self):
        fields, out = run_preauth(
            "sp-enroll", env={"DUO_EXPECT_ENROLL_URL": SP_ENROLL_URL})
        self.assertEqual(fields["ret"], "DUO_OK")
        self.assertEqual(fields["result"], "ENROLL")
        self.assertEqual(fields["enroll_portal_url"], "matches")
        self.assertEqual(
            fields["status_msg"], "Enroll an authentication device to proceed")
        # FR-LOG-002: the URL must not reach any output, including
        # duo_geterr() and the conversation functions
        self.assertNotIn(SP_ENROLL_URL, out)
        self.assertNotIn("portal?code=", out)
        self.assertEqual(fields["err"], "")
        self.assertNoConv(fields)

    def test_verified_push(self):
        fields, _ = run_preauth("sp-auth-vp")
        self.assertEqual(fields["ret"], "DUO_OK")
        self.assertEqual(fields["result"], "AUTH")
        self.assertEqual(fields["n_devices"], "1")
        self.assertEqual(fields["txid"], VERIFIED_PUSH_TXID)
        self.assertEqual(fields["verification_code"], VERIFIED_PUSH_CODE)
        self.assertEqual(fields["verification_code_expiration"], "2000000000")
        self.assertNoConv(fields)

    def test_verified_push_bad_code(self):
        fields, _ = run_preauth("sp-auth-vp-bad-code")
        self.assertEqual(fields["ret"], "DUO_OK")
        self.assertEqual(fields["txid"], VERIFIED_PUSH_TXID)
        self.assertEqual(fields["verification_code"], "(null)")

    def test_verified_push_code_without_txid_ignored(self):
        fields, _ = run_preauth("sp-auth-vp-no-txid")
        self.assertEqual(fields["ret"], "DUO_OK")
        self.assertEqual(fields["txid"], "(null)")
        self.assertEqual(fields["verification_code"], "(null)")
        self.assertEqual(fields["verification_code_expiration"], "0")

    def test_failmode_param_sent(self):
        fields, _ = run_preauth("sp-failmode", "safe")
        self.assertEqual(fields["status_msg"], "failmode=open")
        fields, _ = run_preauth("sp-failmode", "secure")
        self.assertEqual(fields["status_msg"], "failmode=closed")

    def test_client_ip_sent(self):
        fields, _ = run_preauth("sp-ipaddr", env={"DUO_CLIENT_IP": "192.0.2.7"})
        self.assertEqual(fields["status_msg"], "ipaddr=192.0.2.7")

    def test_server_error_failmode(self):
        for username in ("500", "sp-allow-no-status", "sp-bad-result",
                         "sp-no-response"):
            for failmode, result in (("safe", "ALLOW"), ("secure", "DENY")):
                with self.subTest(username=username, failmode=failmode):
                    fields, _ = run_preauth(username, failmode)
                    self.assertEqual(fields["ret"], "DUO_SERVER_ERROR")
                    self.assertEqual(fields["result"], result)
                    self.assertEqual(fields["status_msg"], "(null)")
                    self.assertEqual(fields["n_devices"], "0")
                    self.assertNotEqual(fields["err"], "")

    def test_abort_leaves_resp_null(self):
        # Unexpected HTTP status (404): no failmode, resp is NULL
        fields, _ = run_preauth("sp-unknown-user")
        self.assertEqual(fields["ret"], "DUO_ABORT")
        self.assertEqual(fields["resp"], "NULL")

    def test_invalid_failmode(self):
        fields, _ = run_preauth("sp-allow", "7")
        self.assertEqual(fields["ret"], "DUO_CLIENT_ERROR")
        self.assertEqual(fields["resp"], "NULL")
        self.assertEqual(fields["err"], "invalid failmode")


class TestPreauthNetworkFailure(unittest.TestCase):
    def test_network_failure_failsafe(self):
        fields, _ = run_preauth("sp-allow", "safe", host=DEAD_HOST)
        self.assertEqual(fields["ret"], "DUO_CONN_ERROR")
        self.assertEqual(fields["result"], "ALLOW")
        self.assertEqual(fields["n_devices"], "0")

    def test_network_failure_failsecure(self):
        fields, _ = run_preauth("sp-allow", "secure", host=DEAD_HOST)
        self.assertEqual(fields["ret"], "DUO_CONN_ERROR")
        self.assertEqual(fields["result"], "DENY")
        self.assertEqual(fields["n_devices"], "0")


if __name__ == "__main__":
    unittest.main()
