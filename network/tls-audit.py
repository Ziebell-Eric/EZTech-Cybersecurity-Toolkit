#!/usr/bin/env python3
"""Inspect TLS on an explicitly authorized server; verify trust and hostname."""
import argparse
import socket
import ssl
import sys
from datetime import datetime, timezone


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('host')
    p.add_argument('--port', type=int, default=443)
    p.add_argument('--warn-days', type=int, default=30,
                   help='Report certificates expiring within this many days (default: 30)')
    a = p.parse_args()
    if not 1 <= a.port <= 65535:
        p.error('port must be between 1 and 65535')
    if a.warn_days < 0:
        p.error('warn-days must be nonnegative')
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((a.host, a.port), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=a.host) as s:
                cert = s.getpeercert()
                expires = datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(cert['notAfter']), timezone.utc)
                remaining = expires - datetime.now(timezone.utc)
                print(f'Host: {a.host!r}:{a.port}')
                print(f'TLS: {s.version()}')
                print(f'Cipher: {s.cipher()[0]}')
                print(f'Expires: {expires.isoformat()} ({remaining.days} days)')
                print('Subject:', dict(x[0] for x in cert.get('subject', [])))
                print('Issuer:', dict(x[0] for x in cert.get('issuer', [])))
                sans = [v for k, v in cert.get('subjectAltName', []) if k == 'DNS']
                print('DNS SANs:', repr(sans))
                if remaining.total_seconds() <= a.warn_days * 86400:
                    print('FINDING: Certificate expires within warning threshold.')
                    return 1
                return 0
    except ssl.SSLCertVerificationError as exc:
        print(f'FINDING: Certificate verification failed: {str(exc)!r}', file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, OverflowError) as exc:
        print(f'ERROR: TLS inspection incomplete: {str(exc)!r}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
