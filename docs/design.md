# skull-mailcheck: design

## Goal

In one command, answer two questions about a domain: can someone send mail pretending to be it, and is its own
mail set up to be trusted by receivers? Everything comes from public DNS, read-only.

## Choices

* **DNS only.** No SMTP connection and no test message. The tool can be pointed at any domain without touching that
  domain's servers, and the same DNS questions are what any receiving mail server asks.
* **Lookups are injected.** `check_domain(domain, txt=..., mx=...)` takes two functions. The command line uses
  dnspython; the tests pass a dict. No test needs the network.
* **Every check returns pass / warn / fail / info with a fix.** A check never raises. A DNS error becomes a FAIL with
  the error type, so one broken lookup does not hide the other results.
* **SPF lookups are counted through includes** (RFC 7208 §4.6.4 limit of 10). Includes and redirects are followed
  once each (a `seen` set stops loops). Counting stops past 12, and macros (`%{...}`) are not expanded.
* **DMARC is read for policy, pct and rua.** `p=none` is a warning even with reports, because fake mail is still
  delivered.
* **DKIM selectors cannot be listed from DNS,** so a fixed list of common provider selectors is tried. Missing is a
  WARN, never a FAIL.
* **The score weights** follow what stops spoofing: DMARC 35, SPF 30, DKIM 15, MX 10, MTA-STS 5, TLS-RPT 5.

## Threats considered

* Hostile TXT records (very long, binary, `;`/`=` floods, include loops, 50-deep include chains) must not crash
  the tool or hang it. The stress run in `tests/stress.py` feeds 3000 random zones.
* Input that is not a domain (paths, spaces, leading `-`, more than 253 characters) is refused before any lookup.
  Leading `-` is refused so it cannot be read as a flag downstream.
* Forged DNS answers are out of scope (see SECURITY.md).

## After review 1 (27 November 2026)

* SPF is walked the way a receiver evaluates it (`spf_walk`). Each include/redirect is counted every time it is
  evaluated, and only a loop on the current path stops the walk. Targets with no SPF record are void lookups
  (more than 2 = FAIL). A record without `all` takes its `redirect=` target's qualifier.
* DMARC falls back to the organisational domain and applies its `sp=`. It warns on `sp=none`, on a bad `pct`, when
  `p` is not the first tag, and on an enforcing policy with no `rua=`.
* One time budget per domain (40 s, 3 s per query), and DKIM stops at the first live key.
