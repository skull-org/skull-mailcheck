# Changelog

## 0.1.0 - November 2026 (beta)

First public release.

* Grades MX, SPF, DMARC, DKIM, MTA-STS and TLS-RPT from public DNS, with a 0-100 score, an A-F grade and a fix for
  every problem.
* SPF: one record only, the `all` qualifier, and the 10-lookup limit counted through `include:` and `redirect=`
  (loops and long chains stop safely).
* DMARC: policy, `pct` and whether reports go anywhere (`rua=`).
* DKIM: looks under the common selectors of the big mail providers and flags revoked (empty) keys.
* Plain text or `--json`; the exit code says whether SPF or DMARC failed, for use in CI.
* One independent review; every high and medium finding fixed (docs/reviews/).
* Tests with no network, and a stress run over random and hostile DNS answers.
