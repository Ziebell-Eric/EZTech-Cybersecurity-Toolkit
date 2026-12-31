"""Offline regression tests for the TLS audit's security reporting."""
import contextlib
import importlib.util
import io
from pathlib import Path
import socket
import ssl
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "tls_audit", Path(__file__).resolve().parents[1] / "network" / "tls-audit.py"
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


class TLSAuditTests(unittest.TestCase):
    def run_audit(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.argv", ["tls-audit.py", "example.invalid", *args]):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = audit.main()
        return code, out.getvalue() + err.getvalue()

    def test_expiry_threshold_and_verified_context(self):
        for expiry, expected in [
            ("Jan  1 00:00:00 2099 GMT", 0),
            ("Jan  1 00:00:00 2000 GMT", 1),
        ]:
            with self.subTest(expiry=expiry):
                context = ssl.create_default_context()
                with patch.object(audit.ssl, "create_default_context", return_value=context), \
                     patch.object(audit.socket, "create_connection") as connect, \
                     patch.object(context, "wrap_socket") as wrap:
                    peer = wrap.return_value.__enter__.return_value
                    peer.getpeercert.side_effect = lambda binary_form=False: b'abc' if binary_form else {"notAfter": expiry}
                    peer.version.return_value = "TLSv1.3"
                    peer.cipher.return_value = ("TLS_AES_256_GCM_SHA384",)
                    code, output = self.run_audit()
                    self.assertEqual(code, expected)
                    self.assertIn("Certificate SHA-256: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", output.splitlines())
                    self.assertEqual("FINDING:" in output, expected == 1)
                    self.assertTrue(context.check_hostname)
                    self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                    connect.assert_called_once_with(("example.invalid", 443), timeout=8)
                    wrap.assert_called_once_with(
                        connect.return_value.__enter__.return_value,
                        server_hostname="example.invalid",
                    )

    def test_minimum_tls_version_overrides_weaker_context(self):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        with patch.object(audit.ssl, "create_default_context", return_value=context), \
             patch.object(audit.socket, "create_connection") as connect:
            def check_policy(*args, **kwargs):
                self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
                self.assertTrue(context.check_hostname)
                self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                raise socket.timeout("offline test")
            connect.side_effect = check_policy
            code, output = self.run_audit()
        self.assertEqual(code, 2)
        self.assertIn("inspection timed out", output)
        connect.assert_called_once()

    def test_stronger_tls_policy_and_peer_identity_are_preserved(self):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with patch.object(audit.ssl, "create_default_context", return_value=context), \
             patch.object(audit.socket, "create_connection") as connect:
            def check_policy(*args, **kwargs):
                self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_3)
                self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                self.assertTrue(context.check_hostname)
                raise socket.timeout("offline test")
            connect.side_effect = check_policy
            code, output = self.run_audit()
        self.assertEqual(code, 2)
        self.assertIn("inspection timed out", output)
        connect.assert_called_once()

    def test_certificate_verification_failure(self):
        with patch.object(audit.socket, "create_connection"), \
             patch.object(ssl.SSLContext, "wrap_socket",
                          side_effect=ssl.SSLCertVerificationError("untrusted")):
            code, output = self.run_audit()
        self.assertEqual(code, 1)
        self.assertIn("verification failed", output)

    def test_connection_failure(self):
        with patch.object(audit.socket, "create_connection",
                          side_effect=socket.timeout("timeout")):
            code, output = self.run_audit()
        self.assertEqual(code, 2)
        self.assertIn("inspection timed out", output)

    def test_error_classification(self):
        for error, expected in [
            (socket.gaierror("offline DNS failure"), "DNS resolution failed"),
            (TimeoutError("offline timeout"), "TLS inspection timed out"),
            (ssl.SSLError("offline handshake failure"), "TLS handshake failed"),
            (ConnectionRefusedError("offline refusal"), "TLS inspection incomplete"),
        ]:
            with self.subTest(expected=expected):
                with patch.object(audit.socket, "create_connection", side_effect=error):
                    code, output = self.run_audit()
                self.assertEqual(code, 2)
                self.assertIn(expected, output)

    def test_untrusted_certificate_display_is_escaped(self):
        hostile = "name\x1b[2J\nFORGED\u202e"
        with patch.object(audit.socket, "create_connection"), \
             patch.object(ssl.SSLContext, "wrap_socket") as wrap:
            peer = wrap.return_value.__enter__.return_value
            peer.getpeercert.side_effect = lambda binary_form=False: b'abc' if binary_form else {
                "notAfter": "Jan  1 00:00:00 2099 GMT",
                "subject": ((("commonName", hostile),),),
                "issuer": ((("commonName", hostile),),),
                "subjectAltName": (("DNS", hostile),),
            }
            peer.version.return_value = "TLSv1.3"
            peer.cipher.return_value = ("TLS_AES_256_GCM_SHA384",)
            code, output = self.run_audit()
        self.assertEqual(code, 0)
        for prefix in ("Subject:", "Issuer:", "DNS SANs:"):
            line = next(line for line in output.splitlines() if line.startswith(prefix))
            self.assertIn(r"\x1b", line)
            self.assertIn(r"\nFORGED", line)
            self.assertIn(r"\u202e", line)
        self.assertNotIn("\x1b", output)
        self.assertNotIn("\u202e", output)
        self.assertNotIn("\nFORGED", output)

    def test_ip_sans_are_reported_separately_and_escaped(self):
        hostile = "192.0.2.2\x1b[2J\nFORGED"
        with patch.object(audit.socket, "create_connection"), \
             patch.object(ssl.SSLContext, "wrap_socket") as wrap:
            peer = wrap.return_value.__enter__.return_value
            peer.getpeercert.side_effect = lambda binary_form=False: b'abc' if binary_form else {
                "notAfter": "Jan  1 00:00:00 2099 GMT",
                "subjectAltName": (
                    ("DNS", "example.invalid"),
                    ("IP Address", "192.0.2.1"),
                    ("IP Address", "2001:db8::1"),
                    ("IP Address", hostile),
                    ("email", "ignored@example.invalid"),
                ),
            }
            peer.version.return_value = "TLSv1.3"
            peer.cipher.return_value = ("TLS_AES_256_GCM_SHA384",)
            code, output = self.run_audit()
        self.assertEqual(code, 0)
        self.assertIn("DNS SANs: ['example.invalid']", output.splitlines())
        self.assertIn("IP SANs: " + ascii(["192.0.2.1", "2001:db8::1", hostile]),
                      output.splitlines())
        self.assertNotIn("ignored@example.invalid", output)
        self.assertNotIn("\x1b", output)
        self.assertNotIn("\nFORGED", output)

    def test_untrusted_error_display_is_escaped(self):
        for error, expected in [
            (socket.timeout("timeout\x1b[2J\nFORGED\u202e"), 2),
            (ssl.SSLCertVerificationError("untrusted\x1b[2J\nFORGED\u202e"), 1),
        ]:
            with self.subTest(expected=expected):
                with patch.object(audit.socket, "create_connection", side_effect=error):
                    code, output = self.run_audit()
                self.assertEqual(code, expected)
                self.assertNotIn("\x1b", output)
                self.assertNotIn("\u202e", output)
                self.assertNotIn("\nFORGED", output)
                self.assertIn("FORGED", output)

    def test_valid_timeouts_reach_socket(self):
        for value in ("0.1", "15", "60"):
            with self.subTest(value=value):
                with patch.object(audit.socket, "create_connection",
                                  side_effect=socket.timeout("offline test")) as connect:
                    code, output = self.run_audit("--timeout", value)
                self.assertEqual(code, 2)
                self.assertIn("inspection timed out", output)
                connect.assert_called_once_with(("example.invalid", 443),
                                                timeout=float(value))

    def test_invalid_timeouts_do_not_connect(self):
        for value in ("0", "-1", "0.09", "60.01", "nan", "inf", "-inf", "invalid"):
            with self.subTest(value=value):
                with patch.object(audit.socket, "create_connection") as connect:
                    with self.assertRaises(SystemExit) as raised:
                        self.run_audit("--timeout=" + value)
                    self.assertEqual(raised.exception.code, 2)
                    connect.assert_not_called()

    def test_invalid_arguments_do_not_connect(self):
        for args in [("--port", "0"), ("--port", "65536"), ("--warn-days", "-1")]:
            with self.subTest(args=args):
                with patch.object(audit.socket, "create_connection") as connect:
                    with self.assertRaises(SystemExit) as raised:
                        self.run_audit(*args)
                    self.assertEqual(raised.exception.code, 2)
                    connect.assert_not_called()


    def test_expiry_threshold_boundaries(self):
        from datetime import datetime, timezone

        expiry = "Jan  1 00:00:00 2099 GMT"
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(expiry), timezone.utc)
        from datetime import timedelta

        for remaining, threshold, expected in [
            (timedelta(days=30), "30", 1),
            (timedelta(days=30, microseconds=1), "30", 0),
            (timedelta(days=30, microseconds=-1), "30", 1),
            (timedelta(days=1), "100000000000000000000", 1),
            (timedelta(microseconds=1), "0", 0),
            (timedelta(0), "0", 1),
        ]:
            with self.subTest(remaining=remaining, threshold=threshold):
                with patch.object(audit, "datetime", wraps=datetime) as clock, \
                     patch.object(audit.socket, "create_connection"), \
                     patch.object(ssl.SSLContext, "wrap_socket") as wrap:
                    clock.now.return_value = expires - remaining
                    peer = wrap.return_value.__enter__.return_value
                    peer.getpeercert.side_effect = lambda binary_form=False: (
                        b'abc' if binary_form else {"notAfter": expiry}
                    )
                    peer.version.return_value = "TLSv1.3"
                    peer.cipher.return_value = ("TLS_AES_256_GCM_SHA384",)
                    code, output = self.run_audit("--warn-days", threshold)
                self.assertEqual(code, expected)
                self.assertEqual("FINDING:" in output, expected == 1)



if __name__ == "__main__":
    unittest.main()
