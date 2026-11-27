# skull-mailcheck review 2 (Claude Opus 4.8, 27 November 2026)

This pass re-checks every finding from review 1 and then looks for anything the fixes introduced. **All nine review-1 findings are genuinely fixed**, each with a pinned test: SPF now honours `redirect=` when deciding the `all` qualifier (`spf_walk` → `eff = own_all or redirect_all`), an enforcing DMARC with no `rua=` is a WARN, includes are counted every time they are evaluated (only a loop on the *current path* stops the walk, so the old dedup undercount is gone), the RFC 7208 void-lookup limit (>2 → FAIL, 1–2 → WARN) is implemented, DMARC falls back to the organisational domain and applies `sp=`, `pct` is validated for non-numeric/out-of-range, tag order (`p` must be second) warns, a per-domain time budget plus 3 s per-query lifetime caps wall-clock time, and DKIM stops at the first live key. The counting logic is sound at the boundary (limit 12 > the 10 threshold, so no record above 10 lookups can be undercounted into a PASS), the loop/redirect recursion is bounded (`_path` plus decreasing `limit`), and the stress harness still covers hostile/binary/flood TXT without crashing. The remaining issues are minor and cosmetic — none crashes, hangs, or grades an unsafe SPF/DMARC/MX setup as safe. The one wording slip worth fixing is a detail string that invents a `redirect=` on the very common "no terminal `-all`" record.

## Review-1 findings — status

| # (rev 1) | Status | Evidence |
|---|---|---|
| 1 redirect decides `all` | fixed | `spf_walk` returns `all = own_all or redirect_all`; `check_spf` grades on `w["all"]`. Test `test_review1_spf_redirect_decides_the_all_qualifier` (strict redirect → PASS, `+all` redirect → FAIL). |
| 2 enforcing DMARC w/o rua | fixed | `check_dmarc` `if not rua:` → WARN. Test `test_review1_enforcing_dmarc_without_reports_is_a_warning`; README row matches. |
| 3 include dedup undercount | fixed | Walk counts each evaluation; only `target in _path` stops it. Test `test_review1_repeated_includes_are_counted_each_time` (15 lookups → FAIL). |
| 4 void-lookup limit | fixed | `voids` accumulated; `>2` → FAIL, `1–2` → WARN. Test `test_review1_void_lookups_over_two_fail`. |
| 5 DMARC org-domain + sp | fixed | `org_domain` + `_dmarc_records(org)` fallback, `sp` applied when inherited, `sp=none` warned. Test `test_review1_subdomain_uses_the_org_domain_dmarc_and_sp`. |
| 6 wall-clock / selector cap | fixed | `with_deadline` + `budget_s=40`, `dns_lookups(timeout=3.0)`, DKIM breaks at first live key. Test `test_review1_slow_dns_stays_inside_the_time_budget`. |
| 7 non-numeric pct | fixed | `if not pct.isdigit() or not 0 <= int(pct) <= 100:` → WARN. Test `test_review1_bad_pct_and_tag_order_warn`. |
| 8 tag order | fixed | `order[1] != "p"` → WARN. Same test. |
| 9 missing tests | fixed | Redirect, `+all`-via-redirect, void, org/sp, bad pct, tag order, null-MX, slow-DNS all pinned. |

## New findings (introduced by, or surviving, the fixes)

| # | Severity | Where (file:function) | Problem | Fix |
|---|---|---|---|---|
| 1 | low | check.py:check_spf (lines 183, 194) | `via = "" if spf_all(rec) else " (through its redirect=)"` keys off the *absence of an inline `all`*, not the presence of a `redirect=`. The very common misconfiguration `v=spf1 include:_spf.google.com` (no terminal `all`, no redirect) is correctly graded WARN, but the detail reads "does not end in -all or ~all **(through its redirect=)** …", inventing a redirect the record does not have. Grade is right; the user-facing explanation is wrong and this case is frequent. | Set `via` only when the record actually contains a `redirect=` term (e.g. test `TARGET`/`redirect=` against `spf_terms(rec)`), not merely when `spf_all(rec)` is empty. |
| 2 | low | check.py:check_mta_sts / check_tls_rpt (294–309); check_domain docstring (346–347) and README "What it does not do" | When the 40 s budget is spent, `with_deadline` makes the MTA-STS/TLS-RPT lookups raise; both checks swallow that into `INFO` ("not published"), and `INFO` scores **full weight** in `Report.score`. So a timed-out advisory check is scored identically to a pass, which contradicts the stated guarantee "Anything left unasked … is graded like a DNS error, never as a pass." Impact on the grade is nil (these two are advisory and absent==INFO==full by design, and the safety-critical MX/SPF/DMARC all FAIL on timeout), so no unsafe setup is graded safe — the claim is just narrowly false. | Narrow the docstring/README claim to the scored (MX/SPF/DMARC/DKIM) checks, or have the advisory checks return a distinct "not checked — DNS timed out" state instead of INFO when the deadline tripped. |
| 3 | nit | check.py:check_dmarc (lines 244, 264–267) | `rua = "rua" in tags` counts an empty `rua=` (no URI) as a present report address, so `v=DMARC1; p=reject; rua=` is graded PASS "reports go to the rua= address" although no destination is set. | Treat an empty/whitespace `rua=` value as missing (e.g. `rua = bool(tags.get("rua", "").strip())`). |

## Verdict

Ship-worthy and materially improved over review 1: the SPF `redirect=`/void/lookup-counting and DMARC org-domain/`sp`/`rua`/`pct`/tag-order grading now follow RFC 7208/7489 for the cases the tool can see from DNS, the fixes added genuine regression tests, and nothing here crashes, hangs, or grades an unsafe SPF/DMARC/MX setup as safe. The three remaining items are cosmetic/wording only — finding #1 (the phantom "through its redirect=" on the common missing-`-all` record) is the one worth fixing before the next release; #2 and #3 are documentation/edge-case polish.

## Fixes after review 2 (27 November 2026)

All three are fixed and pinned in `tests/test_skull_mailcheck.py::test_review2_*`. (1) "through its redirect=" is
shown only when the record has a `redirect=`. (2) An MTA-STS / TLS-RPT lookup that errors or runs out of time is
graded WARN, not "not published". (3) An empty `rua=` counts as missing.
