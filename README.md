# skull-mailcheck

**Can someone send email pretending to be your company? Does your own email land in the inbox?**
`skull-mailcheck` answers both in one command, from public DNS. It's read-only: it never connects to a mail server
and never sends mail.

```console
$ pip install skull-mailcheck
$ skull-mailcheck example.com

example.com: grade B (82/100)

  [OK  ] MX       2 mail server(s): mx1.example-mail.com, mx2.example-mail.com
  [OK  ] SPF      soft fail (~all), 3 lookup(s) of 10
  [WARN] DMARC    p=none - fake mail is reported (but no rua= address, so to nobody) and still delivered
             fix: move to p=quarantine, then p=reject, once reports look clean
  [OK  ] DKIM     signing key found (selector: google)
  [--  ] MTA-STS  not published (optional)
  [--  ] TLS-RPT  not published (optional)
```

## What it checks

| Check | Why it matters | Graded |
|---|---|---|
| **MX** | the domain receives mail | warn if none |
| **SPF** | which servers may send as you | fail: missing, two records, `+all`, more than 10 DNS lookups (every `include:`/`redirect=` counted each time it is evaluated), more than 2 includes that point at nothing; warn: no `-all`/`~all` (a `redirect=` target's counts), one or two empty includes |
| **DMARC** | what receivers do with mail that fakes you | fail: missing, two records, bad policy; warn: `p=none`, `pct` under 100 or not a number, `sp=none`, `p` not the first tag, no report address (`rua=`). A subdomain with no record is graded on its organisational domain's record (and its `sp=`) |
| **DKIM** | your mail is signed | pass: a key under a common selector; warn: none found or the key is revoked |
| **MTA-STS** | senders must use TLS to reach you | advice only |
| **TLS-RPT** | you hear about TLS failures | advice only |

Score: DMARC 35, SPF 30, DKIM 15, MX 10, MTA-STS 5, TLS-RPT 5. A warning counts half. Grades: A 90+, B 75+, C 55+, D 35+, F below.

## Use it in CI

```console
skull-mailcheck yourcompany.com --json > mail-security.json
```

The exit code is `1` when SPF or DMARC fails for any domain, `2` for bad input, and `0` otherwise. It takes
several domains at once, and links or email addresses work too (`https://www.example.com/contact`,
`someone@example.com`).

From Python:

```python
from skull_mailcheck import check_domain
report = check_domain("example.com")
print(report.grade, report.score)
for c in report.checks:
    print(c.name, c.status, c.detail, c.fix)
```

## What it does not do

* It does not prove a DKIM key is missing. A custom selector it doesn't know shows as a warning.
* All DNS questions for one domain share a 40-second budget. Anything left unasked is graded like a DNS error,
  never as a pass.
* The organisational domain uses a short built-in list of two-label suffixes (`co.uk`, `co.in` ...), not the full
  Public Suffix List.
* It trusts your DNS resolver. To protect against forged answers, use a validating resolver.
* It does not test delivery. To see where your mail lands, send a message to a mailbox you control.

## Made by SKULL

SKULL is the security lab of [adris.tech](https://www.adris.tech/skull). Our other open-source tool is
[skull-locker](https://github.com/skull-org/skull-locker), which locks a file with a password. Licence: Apache-2.0.
