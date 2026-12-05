"""Unit tests for auth_worker.py (TOTP, JWT decode, error classification, CLI stdin/stdout contract)."""
from __future__ import annotations

import base64
import binascii
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

PY_DIR = Path(__file__).resolve().parent
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

import auth_worker


class AuthWorkerTests(unittest.TestCase):
    def test_extract_auth_error_code_detects_deactivated_variants(self):
        nested = json.dumps({"error": {"code": "account_deactivated", "message": "Account deactivated"}})
        self.assertEqual(auth_worker._extract_auth_error_code(nested), "account_deactivated")

        by_msg = json.dumps({"error": {"code": "other", "message": "Your account has been deleted or deactivated."}})
        self.assertEqual(auth_worker._extract_auth_error_code(by_msg), "account_deactivated")

        top_level = json.dumps({"code": "ACCOUNT_DEACTIVATED"})
        self.assertEqual(auth_worker._extract_auth_error_code(top_level), "account_deactivated")

        plain_text = "HTTP 403: account_deactivated by policy"
        self.assertEqual(auth_worker._extract_auth_error_code(plain_text), "account_deactivated")

        unrelated = json.dumps({"error": {"code": "invalid_mfa_code", "message": "Wrong code"}})
        self.assertEqual(auth_worker._extract_auth_error_code(unrelated), "")
        self.assertEqual(auth_worker._extract_auth_error_code(""), "")

    def test_get_totp_matches_rfc6238_vector_and_validates_base32(self):
        # RFC 6238 Appendix B: SHA-1 seed "12345678901234567890", T=59 -> 94287082 (6-digit: 287082)
        rfc_seed = "gezd gn bv gy3t qojq gezd gn bv gy3t qojq"
        with mock.patch.object(auth_worker.time, "time", return_value=59.0):
            self.assertEqual(auth_worker.get_totp(rfc_seed), "287082")

        with self.assertRaises(binascii.Error):
            auth_worker.get_totp("!!!not-base32!!!")

    def test_get_totp_safe_waits_near_30s_boundary(self):
        rfc_seed = "gezd gn bv gy3t qojq gezd gn bv gy3t qojq"
        # Near rollover (t=29.0 -> 1.0s left < 2.5s): must sleep past boundary before computing
        with mock.patch.object(auth_worker.time, "time", side_effect=[29.0, 30.2]), \
             mock.patch.object(auth_worker.time, "sleep") as m_sleep:
            code = auth_worker.get_totp_safe(rfc_seed)
            self.assertEqual(len(code), 6)
            self.assertTrue(code.isdigit())
            m_sleep.assert_called_once()
            self.assertAlmostEqual(m_sleep.call_args[0][0], 1.15, places=2)

        # Plenty of time left (t=10.0 -> 20s left): must not sleep
        with mock.patch.object(auth_worker.time, "time", return_value=10.0), \
             mock.patch.object(auth_worker.time, "sleep") as m_sleep:
            code = auth_worker.get_totp_safe(rfc_seed)
            self.assertEqual(len(code), 6)
            m_sleep.assert_not_called()

    def test_resolve_proxy_honors_no_local_probe_and_explicit(self):
        self.assertEqual(
            auth_worker.resolve_proxy("http://10.0.0.1:8080"),
            "http://10.0.0.1:8080",
        )
        with mock.patch.dict("os.environ", {"MAGPIE_GPTFREE_NO_LOCAL_PROXY_PROBE": "1"}, clear=True), \
             mock.patch("socket.create_connection") as m_sock:
            self.assertEqual(auth_worker.resolve_proxy(""), "")
            m_sock.assert_not_called()

    def test_parse_jwt_payload(self):
        payload = {"sub": "user-1", "exp": 1900000000}
        b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
        token = f"eyJhbGciOiJSUzI1NiJ9.{b64}.sig"
        self.assertEqual(auth_worker.parse_jwt_payload(token), payload)
        self.assertEqual(auth_worker.parse_jwt_payload("not.a.valid.jwt"), {})
        self.assertEqual(auth_worker.parse_jwt_payload(""), {})

    def _run_main_with_stdin(self, raw_stdin: str) -> dict:
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(raw_stdin)), mock.patch.object(sys, "stdout", out):
            auth_worker.main()
        return json.loads(out.getvalue().strip())

    def test_main_rejects_invalid_inputs(self):
        self.assertEqual(self._run_main_with_stdin("not-json"), {"ok": False, "error": "auth_worker_error"})
        self.assertEqual(self._run_main_with_stdin(json.dumps({"action": "other"})), {"ok": False, "error": "invalid_input"})
        self.assertEqual(
            self._run_main_with_stdin(json.dumps({"action": "authenticate", "email": "a@example.com", "password": ""})),
            {"ok": False, "error": "missing_login"},
        )

    def test_main_sanitizes_success_and_error_outputs(self):
        fake_ok = {
            "ok": True,
            "email": "secret@example.com",
            "password": "super-secret-password",
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "access_token": "tok_abc",
            "refresh_token": "rt_xyz",
            "id_token": "id_123",
            "expires_in": 3600,
        }
        payload = json.dumps({
            "action": "authenticate",
            "email": "secret@example.com",
            "password": "super-secret-password",
            "totp_secret": "JBSWY3DPEHPK3PXP",
            "proxy": "socks5h://user:pass@127.0.0.1:1080",
        })
        with mock.patch.object(auth_worker, "login_with_password_and_totp", return_value=fake_ok) as m:
            res = self._run_main_with_stdin(payload)
            m.assert_called_once_with(
                "secret@example.com",
                "super-secret-password",
                "JBSWY3DPEHPK3PXP",
                proxy="socks5h://user:pass@127.0.0.1:1080",
            )
        self.assertTrue(res["ok"])
        self.assertEqual(res["access_token"], "tok_abc")
        self.assertEqual(res["refresh_token"], "rt_xyz")
        self.assertNotIn("password", res)
        self.assertNotIn("totp_secret", res)
        self.assertNotIn("email", res)

        fake_err = {"ok": False, "error": "account_deactivated", "detail": "raw HTML secret body"}
        with mock.patch.object(auth_worker, "login_with_password_and_totp", return_value=fake_err):
            err_res = self._run_main_with_stdin(payload)
        self.assertEqual(err_res, {"ok": False, "error": "account_deactivated"})
        self.assertNotIn("detail", err_res)


if __name__ == "__main__":
    unittest.main()
