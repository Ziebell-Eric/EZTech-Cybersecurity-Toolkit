# Credential exposure response checklist

Use only for accounts, repositories and systems you administer or are authorized to investigate. Never paste live secrets into tickets, chat, or audit reports.

## Containment

- Record discovery time (UTC), affected service, credential type and incident owner without recording the secret itself.
- Notify the service owner and incident lead through an approved channel.
- Revoke exposed tokens or keys at their issuer promptly. Coordinate replacement of production credentials with service owners to minimize outages; do not delay urgent containment solely to preserve evidence.
- Replace affected credentials using the approved secret manager and least-privilege scopes. Check dependent services for successful authentication.
- Invalidate affected sessions where supported; password changes alone may not revoke existing sessions.

## Investigation

- Preserve relevant access and audit logs in restricted storage, including timestamps, actor identifiers and affected resource identifiers. Follow organizational evidence handling procedures.
- Review activity from the earliest plausible exposure through revocation, including unusual authentication, privilege changes and access to sensitive resources.
- Identify downstream credentials or systems potentially affected by the exposed permissions. Escalate suspected misuse to the incident lead.
- If exposure occurred in Git, treat the credential as compromised even after deleting the file. Review forks, clones, build artifacts and logs; coordinate any history rewrite with repository owners. History cleanup is not a substitute for revocation.

## Recovery and verification

- Confirm revocation in the issuer's administrative interface or audit records; avoid replaying exposed credentials.
- Verify authorized applications work with replacement credentials and that monitoring remains active.
- Review secret scanning and push protection settings, credential lifetime, access scopes and storage practices.
- Document containment time, evidence locations, remaining risks and follow-up owners. Close only after the incident lead accepts residual risk.
