# Suspicious sign-in triage checklist

Use only for identities and systems you are authorized to administer. Do not collect passwords, session cookies, or live tokens in incident records.

## Validate the alert

- Record the alert ID, identity, UTC timestamp, application, source IP, device identifier, authentication result and correlation ID where available.
- Distinguish failed attempts from successful authentication. Review MFA outcomes, conditional access decisions and token issuance records where available.
- Compare with known device inventory, approved VPN egress and expected travel. IP geolocation alone is not proof of compromise.
- Contact the account owner through a previously verified channel, not the potentially compromised account.

## Contain suspected compromise

- Escalate credible unauthorized successful sign-ins to the incident lead. Preserve relevant identity and application logs in restricted storage.
- Coordinate account restriction, session revocation and credential rotation with the identity administrator. For service or emergency-access accounts, assess dependencies and maintain authorized recovery access.
- Review newly registered MFA methods, recovery information, delegated permissions and application consents. Remove unauthorized changes after preserving evidence and obtaining required approval.
- Review mailbox forwarding, inbox rules and administrative role changes where applicable.

## Verify recovery

- Confirm containment through administrative audit records; do not replay suspected stolen tokens.
- Verify the legitimate owner can authenticate using approved methods and that required monitoring remains enabled.
- Review subsequent sign-ins and resource access for recurrence. Document the observation period, evidence locations, outstanding risks and responsible owners.
- Record the disposition as confirmed compromise, benign activity or unresolved suspicion, with supporting evidence. Escalate unresolved cases rather than treating missing logs as proof of safety.
