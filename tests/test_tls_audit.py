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
                    peer.getpeercert.return_value = {"notAfter": expiry}
                    peer.version.return_value = "TLSv1.3"
                    peer.cipher.return_value = ("TLS_AES_256_GCM_SHA384",)
                    code, output = self.run_audit()
                    self.assertEqual(code, expected)
                    self.assertEqual("FINDING:" in output, expected == 1)
                    self.assertTrue(context.check_hostname)
                    self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                    connect.assert_called_once_with(("example.invalid", 443), timeout=8)
                    wrap.assert_called_once_with(
                        connect.return_value.__enter__.return_value,
                        server_hostname="example.invalid",
                    )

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
        self.assertIn("inspection incomplete", output)

    def test_invalid_arguments_do_not_connect(self):
        for args in [("--port", "0"), ("--port", "65536"), ("--warn-days", "-1")]:
            with self.subTest(args=args):
                with patch.object(audit.socket, "create_connection") as connect:
                    with self.assertRaises(SystemExit) as raised:
                        self.run_audit(*args)
                    self.assertEqual(raised.exception.code, 2)
                    connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
