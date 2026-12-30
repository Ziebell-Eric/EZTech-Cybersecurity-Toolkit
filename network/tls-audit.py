#!/usr/bin/env python3
"""Inspect TLS on an explicitly authorized server; verify trust and hostname."""
import argparse
import hashlib
import socket
import ssl
import sys
from datetime import datetime, timezone


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('host')
    p.add_argument('--port', type=int, default=443)
    p.add_argument('--timeout', type=float, default=8.0,
                   help='Connection and handshake timeout in seconds (default: 8)')
    p.add_argument('--warn-days', type=int, default=30,
                   help='Report certificates expiring within this many days (default: 30)')
    a = p.parse_args()
    if not 1 <= a.port <= 65535:
        p.error('port must be between 1 and 65535')
    if not 0.1 <= a.timeout <= 60:
        p.error('timeout must be between 0.1 and 60 seconds')
    if a.warn_days < 0:
        p.error('warn-days must be nonnegative')
    try:
        ctx = ssl.create_default_context()
        # Reject obsolete TLS versions even if platform defaults are weaker.
        if ctx.minimum_version < ssl.TLSVersion.TLSv1_2:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        # Preserve stronger platform policies and explicitly require peer identity.
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        with socket.create_connection((a.host, a.port), timeout=a.timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=a.host) as s:
                cert = s.getpeercert()
                fingerprint = hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()
                expires = datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(cert['notAfter']), timezone.utc)
                remaining = expires - datetime.now(timezone.utc)
                print(f'Host: {ascii(a.host)}:{a.port}')
                print(f'Certificate SHA-256: {fingerprint}')
                print(f'TLS: {s.version()}')
                print(f'Cipher: {s.cipher()[0]}')
                print(f'Expires: {expires.isoformat()} ({remaining.days} days)')
                print('Subject:', ascii(dict(pair for rdn in cert.get('subject', []) for pair in rdn)))
                print('Issuer:', ascii(dict(pair for rdn in cert.get('issuer', []) for pair in rdn)))
                sans = [v for k, v in cert.get('subjectAltName', []) if k == 'DNS']
                print('DNS SANs:', ascii(sans))
                ip_sans = [v for k, v in cert.get('subjectAltName', []) if k == 'IP Address']
                print('IP SANs:', ascii(ip_sans))
                if remaining.days < a.warn_days or (
                        remaining.days == a.warn_days and
                        remaining.seconds == 0 and remaining.microseconds == 0):
                    print('FINDING: Certificate expires within warning threshold.')
                    return 1
                return 0
    except ssl.SSLCertVerificationError as exc:
        print(f'FINDING: Certificate verification failed: {ascii(str(exc))}', file=sys.stderr)
        return 1
    except socket.gaierror as exc:
        print(f'ERROR: DNS resolution failed: {ascii(str(exc))}', file=sys.stderr)
        return 2
    except TimeoutError as exc:
        print(f'ERROR: TLS inspection timed out: {ascii(str(exc))}', file=sys.stderr)
        return 2
    except ssl.SSLError as exc:
        print(f'ERROR: TLS handshake failed: {ascii(str(exc))}', file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, OverflowError) as exc:
        print(f'ERROR: TLS inspection incomplete: {ascii(str(exc))}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
