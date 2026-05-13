# Executive Protection Correlation — Rev 1.1 v0.9

## Purpose

Build a C-suite exposure summary using evidence already collected across identity, phishing, mailbox, OAuth, and Conditional Access domains.

## Evidence Sources

```text
/groups/{id}/members
/users title fallback
authentication-methods.normalized.json
conditional-access.normalized.json
mailbox-persistence.normalized.json
oauth-consent.normalized.json
```

## Current Score Inputs

- MFA capability evidence
- Weak MFA method evidence
- Passwordless capability
- External mailbox forwarding
- External inbox forwarding rules
- High-risk OAuth grants
- Obvious all-user Conditional Access coverage

## Consultant Notes

- Executives are a protected identity tier, even when they are not administrators.
- C-suite risk is business authority mapped into identity risk.
- Protecting the CEO while ignoring mailbox persistence is not executive protection.
- OAuth consent is where phishing becomes durable access.

## Current Limitations

- Title-based discovery is a fallback and should be validated by a human.
- CA correlation is heuristic in this scaffold.
- Defender anti-phish impersonation correlation is planned for a later pass.
- MAM executive coverage correlation is planned for a later pass.
