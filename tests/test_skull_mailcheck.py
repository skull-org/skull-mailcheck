"""skull-mailcheck: every grade is decided from DNS answers given here - no network."""
import json

import pytest

from skull_mailcheck import check as C
from skull_mailcheck.__main__ import main


def zone(records: dict):
    """txt/mx lookups over a dict {name: [answers]}; MX under ('MX', name)."""
    def txt(name):
        return list(records.get(name.lower(), []))

    def mx(name):
        return list(records.get(("MX", name.lower()), []))
    return txt, mx


GOOD = {
    ("MX", "good.com"): ["mx1.good.com", "mx2.good.com"],
    "good.com": ["google-site-verification=x", "v=spf1 include:_spf.mail.example -all"],
    "_spf.mail.example": ["v=spf1 ip4:10.0.0.0/8 -all"],
    "_dmarc.good.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@good.com"],
    "google._domainkey.good.com": ["v=DKIM1; k=rsa; p=MIIBIjAN"],
    "_mta-sts.good.com": ["v=STSv1; id=1"],
    "_smtp._tls.good.com": ["v=TLSRPTv1; rua=mailto:tls@good.com"],
}


def by_name(rep):
    return {c.name: c for c in rep.checks}


def test_a_well_set_domain_gets_an_a():
    txt, mx = zone(GOOD)
    rep = C.check_domain("good.com", txt=txt, mx=mx)
    assert rep.score == 100 and rep.grade == "A"
    assert all(c.status == C.PASS for c in rep.checks)


@pytest.mark.parametrize("text,want", [
    ("https://www.Good.com/contact", "good.com"), ("someone@good.com", "good.com"), ("good.com.", "good.com"),
    ("sub.good.co.in:443", "sub.good.co.in")])
def test_domains_are_cleaned_from_links_and_addresses(text, want):
    assert C.clean_domain(text) == want


@pytest.mark.parametrize("bad", ["", "localhost", "not a domain", "-bad.com", "a..b", "x" * 300 + ".com"])
def test_bad_input_is_refused(bad):
    with pytest.raises(ValueError):
        C.clean_domain(bad)


def test_no_spf_and_no_dmarc_fail():
    txt, mx = zone({("MX", "open.com"): ["mx.open.com"]})
    rep = by_name(C.check_domain("open.com", txt=txt, mx=mx))
    assert rep["SPF"].status == C.FAIL and rep["DMARC"].status == C.FAIL
    assert "anyone can claim" in rep["SPF"].detail


def test_two_spf_records_fail():
    txt, mx = zone({"two.com": ["v=spf1 -all", "v=spf1 include:x.com -all"]})
    assert C.check_spf("two.com", txt).status == C.FAIL


def test_plus_all_fails_and_question_all_warns():
    assert C.check_spf("a.com", zone({"a.com": ["v=spf1 +all"]})[0]).status == C.FAIL
    assert C.check_spf("a.com", zone({"a.com": ["v=spf1 mx ?all"]})[0]).status == C.WARN
    assert C.check_spf("a.com", zone({"a.com": ["v=spf1 mx"]})[0]).status == C.WARN
    assert C.check_spf("a.com", zone({"a.com": ["v=spf1 mx ~all"]})[0]).status == C.PASS


def test_spf_lookups_follow_includes_and_stop_past_ten():
    recs = {"big.com": ["v=spf1 " + " ".join(f"include:i{i}.net" for i in range(4)) + " -all"]}
    for i in range(4):
        recs[f"i{i}.net"] = ["v=spf1 a mx include:x%d.org -all" % i]
    txt, _ = zone(recs)
    c = C.check_spf("big.com", txt)
    assert c.status == C.FAIL and "limit of 10" in c.detail


def test_spf_include_loops_do_not_hang():
    txt, _ = zone({"loop.com": ["v=spf1 include:loop.com -all"]})
    assert C.spf_lookups_deep("v=spf1 include:loop.com -all", txt) <= 3


def test_dmarc_none_warns_and_says_reports_go_nowhere_without_rua():
    c = C.check_dmarc("a.com", zone({"_dmarc.a.com": ["v=DMARC1; p=none"]})[0])
    assert c.status == C.WARN and "to nobody" in c.detail


def test_dmarc_partial_pct_warns_and_bad_policy_fails():
    assert C.check_dmarc("a.com", zone({"_dmarc.a.com": ["v=DMARC1; p=reject; pct=20"]})[0]).status == C.WARN
    assert C.check_dmarc("a.com", zone({"_dmarc.a.com": ["v=DMARC1; p=maybe"]})[0]).status == C.FAIL
    assert C.check_dmarc("a.com", zone({"_dmarc.a.com": ["v=DMARC1; p=quarantine; rua=mailto:d@a.com"]})[0]).status         == C.PASS


def test_dkim_finds_a_key_flags_a_revoked_one_and_warns_when_missing():
    assert C.check_dkim("a.com", zone({"hostingermail-a._domainkey.a.com": ["v=DKIM1;k=rsa;p=MIIB"]})[0]).status \
        == C.PASS
    revoked = C.check_dkim("a.com", zone({"s1._domainkey.a.com": ["v=DKIM1; p="]})[0])
    assert revoked.status == C.WARN and "revoked" in revoked.detail
    assert C.check_dkim("a.com", zone({})[0]).status == C.WARN


def test_a_dns_error_is_a_fail_not_a_crash():
    def broken(name):
        raise TimeoutError("dns down")
    rep = by_name(C.check_domain("a.com", txt=broken, mx=broken))
    assert rep["MX"].status == C.FAIL and rep["SPF"].status == C.FAIL and rep["DMARC"].status == C.FAIL


def test_parse_tags_keeps_the_first_value_and_lower_case_keys():
    assert C.parse_tags("v=DMARC1; P=reject; p=none; rua=mailto:a@b=c") == {"v": "DMARC1", "p": "reject",
                                                                              "rua": "mailto:a@b=c"}


def test_text_report_shows_the_fix_for_problems_only():
    txt, mx = zone({"_dmarc.a.com": ["v=DMARC1; p=none; rua=mailto:x@a.com"], "a.com": ["v=spf1 -all"]})
    out = C.text_report(C.check_domain("a.com", txt=txt, mx=mx))
    assert "grade" in out and "fix: move to p=quarantine" in out


def test_the_command_line(monkeypatch, capsys):
    txt, mx = zone(GOOD)
    monkeypatch.setattr(C, "dns_lookups", lambda timeout=5.0: (txt, mx))
    assert main(["good.com", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["grade"] == "A"
    assert main(["not a domain"]) == 2
    open_txt, open_mx = zone({})
    monkeypatch.setattr(C, "dns_lookups", lambda timeout=5.0: (open_txt, open_mx))
    assert main(["open.com"]) == 1
    assert main([]) == 2


# ---- review 1 (27 Nov 2026) findings, pinned
def test_review1_spf_redirect_decides_the_all_qualifier():
    strict = zone({"a.com": ["v=spf1 redirect=_spf.prov.net"], "_spf.prov.net": ["v=spf1 ip4:1.2.3.4 -all"]})[0]
    c = C.check_spf("a.com", strict)
    assert c.status == C.PASS and "-all" in c.detail and "redirect" in c.detail
    open_ = zone({"a.com": ["v=spf1 redirect=open.net"], "open.net": ["v=spf1 +all"]})[0]
    assert C.check_spf("a.com", open_).status == C.FAIL


def test_review1_enforcing_dmarc_without_reports_is_a_warning():
    c = C.check_dmarc("a.com", zone({"_dmarc.a.com": ["v=DMARC1; p=reject"]})[0])
    assert c.status == C.WARN and "rua" in c.detail


def test_review1_repeated_includes_are_counted_each_time():
    recs = {"a.com": ["v=spf1 include:x.net include:y.net include:z.net -all"]}
    for b in ("x.net", "y.net", "z.net"):
        recs[b] = ["v=spf1 include:shared.net -all"]
    recs["shared.net"] = ["v=spf1 a mx exists:e.net -all"]
    # 3 + 3 x (1 + 3) = 15 lookups at a receiver, though shared.net is one name
    assert C.check_spf("a.com", zone(recs)[0]).status == C.FAIL


def test_review1_void_lookups_over_two_fail():
    t = zone({"a.com": ["v=spf1 include:n1.net include:n2.net include:n3.net -all"]})[0]
    c = C.check_spf("a.com", t)
    assert c.status == C.FAIL and "limit of 2" in c.detail
    one = zone({"a.com": ["v=spf1 include:n1.net -all"]})[0]
    assert C.check_spf("a.com", one).status == C.WARN


def test_review1_subdomain_uses_the_org_domain_dmarc_and_sp():
    t = zone({"_dmarc.example.co.uk": ["v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.co.uk"]})[0]
    c = C.check_dmarc("mail.example.co.uk", t)
    assert c.status == C.PASS and "example.co.uk" in c.detail and "quarantine" in c.detail
    assert C.org_domain("a.b.example.com") == "example.com"
    weak = zone({"_dmarc.a.com": ["v=DMARC1; p=reject; sp=none; rua=mailto:d@a.com"]})[0]
    assert C.check_dmarc("a.com", weak).status == C.WARN


def test_review1_bad_pct_and_tag_order_warn():
    assert C.check_dmarc("a.com", zone({"_dmarc.a.com": ["v=DMARC1; p=reject; pct=abc; rua=mailto:d@a.com"]})[0]
                         ).status == C.WARN
    assert C.check_dmarc("a.com", zone({"_dmarc.a.com": ["v=DMARC1; rua=mailto:d@a.com; p=reject"]})[0]
                         ).status == C.WARN


def test_review1_null_mx_means_no_mail():
    c = C.check_mx("a.com", zone({("MX", "a.com"): ["."]})[1])
    assert c.status == C.WARN and "does not receive" in c.detail


def test_review1_slow_dns_stays_inside_the_time_budget():
    import time

    def slow(name):
        time.sleep(0.05)
        return []
    t0 = time.monotonic()
    rep = C.check_domain("slow.com", txt=slow, mx=slow, budget_s=0.3)
    assert time.monotonic() - t0 < 1.0
    assert by_name(rep)["DMARC"].status in (C.FAIL, C.WARN)       # never a pass for what was not asked


# ---- review 2 (27 Nov 2026)
def test_review2_no_phantom_redirect_and_empty_rua_and_timeouts_not_full_marks():
    c = C.check_spf("a.com", zone({"a.com": ["v=spf1 include:x.net"], "x.net": ["v=spf1 ip4:1.2.3.4"]})[0])
    assert c.status == C.WARN and "redirect" not in c.detail
    assert C.check_dmarc("a.com", zone({"_dmarc.a.com": ["v=DMARC1; p=reject; rua="]})[0]).status == C.WARN

    def broken(name):
        raise TimeoutError("budget")
    assert C.check_mta_sts("a.com", broken).status == C.WARN and C.check_tls_rpt("a.com", broken).status == C.WARN
