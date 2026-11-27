# Security policy

**Please do not open a public issue for a vulnerability.** Report it privately through GitHub's
[private vulnerability reporting](https://github.com/skull-org/skull-mailcheck/security/advisories/new),
or by email to founder@adris.tech. We confirm receipt within 3 working days.

## Scope

In scope: a DNS answer that makes the checker crash, hang, run code, or grade an unsafe setup as safe.

Out of scope: DNS answers a resolver itself has forged (use a validating resolver), and selectors the tool does not
know about (a custom DKIM selector shows as a warning, not a pass).
