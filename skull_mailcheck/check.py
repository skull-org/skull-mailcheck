"""skull-mailcheck: is a domain's email set up so that nobody can send mail in its name, and so its own mail lands?

Read-only. It asks public DNS for the records every mail provider looks at and grades each one:

    MX        does the domain receive mail at all
    SPF       which servers may send for it (one record, ends in -all or ~all, at most 10 DNS lookups)
    DMARC     what receivers do with mail that fails (p=reject / quarantine / none) and where reports go
    DKIM      a signing key under one of the usual selectors (a miss is a warning - the selector may be custom)
    MTA-STS   receiving servers must use TLS (optional, graded as advice)
    TLS-RPT   where TLS failure reports go (optional, graded as advice)

Nothing is sent to the domain and no mail server is contacted - only DNS questions any resolver answers.
"""
from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from typing import Callable

PASS, WARN, FAIL, INFO = "pass", "warn", "fail", "info"
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "smtp",
                  "mxvault", "hostingermail-a", "hostingermail-b", "hostingermail-c", "zoho", "protonmail", "fm1", "everlytickey1", "mandrill", "sendgrid", "amazonses")
SPF_LOOKUP_TERMS = re.compile(r"^[+~?-]?(include:|a\b|a:|a/|mx\b|mx:|mx/|ptr\b|ptr:|exists:)|^redirect=", re.I)
DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.I)

Lookup = Callable[[str], list]          # name -> list of strings (TXT strings joined, or MX host names)


@dataclass
class Check:
    name: str
    status: str
    detail: str
    fix: str = ""
    record: str = ""


@dataclass
class Report:
    domain: str
    checks: list = field(default_factory=list)

    @property
    def score(self) -> int:
        """0-100: SPF and DMARC weigh most - they are what stops someone sending mail in your name."""
        weight = {"MX": 10, "SPF": 30, "DMARC": 35, "DKIM": 15, "MTA-STS": 5, "TLS-RPT": 5}
        got = 0.0
        for c in self.checks:
            w = weight.get(c.name, 0)
            got += w if c.status in (PASS, INFO) else w / 2 if c.status == WARN else 0
        return round(got)

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 55 else "D" if s >= 35 else "F"

    def to_dict(self) -> dict:
        return {"domain": self.domain, "score": self.score, "grade": self.grade,
                "checks": [asdict(c) for c in self.checks]}


def clean_domain(text: str) -> str:
    """'https://www.Example.com/contact' or 'someone@example.com' -> 'example.com'. Raises ValueError if not a domain."""
    d = str(text or "").strip().lower()
    d = d.rsplit("@", 1)[-1]
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d).split("/", 1)[0].split(":", 1)[0].strip(".")
    d = d.removeprefix("www.")
    if not DOMAIN.match(d):
        raise ValueError(f"not a domain name: {text!r}")
    return d


# ---------------------------------------------------------------- parsing (pure, no DNS)
def parse_tags(record: str) -> dict:
    """'v=DMARC1; p=reject; rua=mailto:x@y' -> {'v': 'DMARC1', 'p': 'reject', 'rua': 'mailto:x@y'} (lower-case keys)."""
    out = {}
    for part in str(record or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip().lower()
            if k and k not in out:
                out[k] = v.strip()
    return out


def spf_records(txts: list) -> list:
    return [t for t in txts if re.match(r"^\s*v=spf1(\s|$)", str(t), re.I)]


def spf_terms(record: str) -> list:
    return str(record or "").split()[1:]


def spf_lookups(record: str) -> int:
    """DNS-querying terms in ONE record (includes are not followed - see spf_lookups_deep)."""
    return sum(1 for t in spf_terms(record) if SPF_LOOKUP_TERMS.match(t))


def spf_all(record: str) -> str:
    """The 'all' qualifier: '-' hard fail, '~' soft fail, '?' neutral, '+' pass-all, '' none."""
    for t in spf_terms(record):
        m = re.match(r"^([+~?-]?)all$", t, re.I)
        if m:
            return m.group(1) or "+"
    return ""


TARGET = re.compile(r"^[+~?-]?include:(\S+)$|^redirect=(\S+)$", re.I)


def spf_walk(record: str, txt: Lookup, *, limit: int = 12, _path=()) -> dict:
    """Evaluate one SPF record the way a receiver counts it (RFC 7208 §4.6.4):
    {"lookups": every include / a / mx / ptr / exists / redirect, counted EACH time it is evaluated (a target seen in
    another branch is counted again - only a loop on the current path stops),
     "voids": include / redirect targets that gave no SPF record (more than 2 = permerror),
     "all": the effective 'all' qualifier - the record's own, or its redirect= target's when it has none (§6.1)}.
    Stops past `limit` lookups, so a hostile chain cannot run long."""
    n, voids, redirect_all = 0, 0, None
    own_all = spf_all(record)
    for t in spf_terms(record):
        if not SPF_LOOKUP_TERMS.match(t):
            continue
        n += 1
        if n > limit:
            break
        m = TARGET.match(t)
        target = (m.group(1) or m.group(2)).lower().rstrip(".") if m else ""
        if not target or "%" in target:
            continue
        if target in _path:                         # a loop: receivers permerror; counted, not followed
            continue
        try:
            sub = spf_records(txt(target))
        except Exception:  # noqa: BLE001 - an unreadable target counts as a void lookup
            sub = []
        if not sub:
            voids += 1
            continue
        w = spf_walk(sub[0], txt, limit=limit - n, _path=_path + (target,))
        n += w["lookups"]
        voids += w["voids"]
        if t.lower().startswith("redirect="):
            redirect_all = w["all"]
        if n > limit:
            break
    eff = own_all if own_all else (redirect_all or "")
    return {"lookups": n, "voids": voids, "all": eff}


def spf_lookups_deep(record: str, txt: Lookup, *, limit: int = 12) -> int:
    """Lookups counted through include: and redirect= (see spf_walk)."""
    return spf_walk(record, txt, limit=limit)["lookups"]


# ---------------------------------------------------------------- the checks
def check_mx(domain: str, mx: Lookup) -> Check:
    try:
        hosts = [h for h in mx(domain) if h and h != "."]
    except Exception as e:  # noqa: BLE001
        return Check("MX", FAIL, f"could not read MX records ({type(e).__name__})", "check the domain's DNS")
    if not hosts:
        return Check("MX", WARN, "no MX record - this domain does not receive email",
                     "fine for a domain that never receives mail; otherwise add your provider's MX records")
    return Check("MX", PASS, f"{len(hosts)} mail server(s): {', '.join(sorted(hosts)[:4])}", record=", ".join(hosts))


def check_spf(domain: str, txt: Lookup) -> Check:
    try:
        recs = spf_records(txt(domain))
    except Exception as e:  # noqa: BLE001
        return Check("SPF", FAIL, f"could not read TXT records ({type(e).__name__})", "check the domain's DNS")
    if not recs:
        return Check("SPF", FAIL, "no SPF record - anyone can claim to send mail from this domain",
                     'add a TXT record like "v=spf1 include:<your mail provider> -all"')
    if len(recs) > 1:
        return Check("SPF", FAIL, f"{len(recs)} SPF records - receivers treat this as an error (permerror)",
                     "merge them into ONE v=spf1 record", record=" | ".join(recs))
    rec = recs[0]
    w = spf_walk(rec, txt)
    q, n = w["all"], w["lookups"]
    via = " (through its redirect=)" if not spf_all(rec) and any(t.lower().startswith("redirect=") for t in spf_terms(rec)) else ""
    if n > 10:
        return Check("SPF", FAIL, f"needs {n} DNS lookups - more than the limit of 10, so it fails at receivers",
                     "remove unused include: entries or flatten them into ip4:/ip6: ranges", record=rec)
    if w["voids"] > 2:
        return Check("SPF", FAIL, f"{w['voids']} include/redirect targets have no SPF record - more than the limit "
                     "of 2, so it fails at receivers", "remove the includes that point at nothing", record=rec)
    if q == "+":
        return Check("SPF", FAIL, f"ends in +all{via} - every server on the internet may send as this domain",
                     "change +all to -all (or ~all while testing)", record=rec)
    if q in ("", "?"):
        return Check("SPF", WARN, f"does not end in -all or ~all{via} - mail from other servers is not marked as "
                     "fake", "end the record with -all (or ~all while testing)", record=rec)
    if w["voids"]:
        return Check("SPF", WARN, f"{w['voids']} include/redirect target(s) have no SPF record (receivers allow 2)",
                     "remove the includes that point at nothing", record=rec)
    if q == "~":
        return Check("SPF", PASS, f"soft fail (~all){via}, {n} lookup(s) of 10", "-all is stricter once all senders "
                     "are listed", record=rec)
    return Check("SPF", PASS, f"hard fail (-all){via}, {n} lookup(s) of 10", record=rec)


# two-label public suffixes common enough to matter for the organisational-domain walk (no public-suffix download)
TWO_LABEL_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in",
                      "firm.in", "gen.in", "ind.in", "com.au", "net.au", "org.au", "co.nz", "co.za", "com.br",
                      "com.sg", "com.my", "co.jp", "com.cn", "com.mx", "co.id", "com.tr", "com.hk", "co.kr"}


def org_domain(domain: str) -> str:
    """'mail.shop.example.co.uk' -> 'example.co.uk' (RFC 7489 §3.2, with a short built-in suffix list)."""
    parts = domain.split(".")
    keep = 3 if ".".join(parts[-2:]) in TWO_LABEL_SUFFIXES else 2
    return ".".join(parts[-keep:])


def _dmarc_records(name: str, txt: Lookup) -> list:
    return [t for t in txt(f"_dmarc.{name}") if re.match(r"^\s*v\s*=\s*DMARC1\s*(;|$)", str(t), re.I)]


def check_dmarc(domain: str, txt: Lookup) -> Check:
    try:
        recs = _dmarc_records(domain, txt)
        org = org_domain(domain)
        inherited = False
        if not recs and org != domain:               # RFC 7489 §6.6.3: a subdomain falls back to its org domain
            recs, inherited = _dmarc_records(org, txt), True
    except Exception as e:  # noqa: BLE001
        return Check("DMARC", FAIL, f"could not read _dmarc records ({type(e).__name__})", "check the domain's DNS")
    if not recs:
        return Check("DMARC", FAIL, "no DMARC record - receivers have no instruction for mail that fakes this domain",
                     'add TXT _dmarc.<domain> "v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>"')
    if len(recs) > 1:
        return Check("DMARC", FAIL, f"{len(recs)} DMARC records - receivers ignore all of them",
                     "keep ONE v=DMARC1 record", record=" | ".join(recs))
    rec = recs[0]
    tags = parse_tags(rec)
    order = [k for k in (part.split("=", 1)[0].strip().lower() for part in rec.split(";") if "=" in part)]
    # an inherited record applies its sp= (subdomain policy) when it has one
    p = (tags.get("sp") if inherited and tags.get("sp") else tags.get("p", "")).lower()
    sp = tags.get("sp", "").lower()
    pct = tags.get("pct", "100").strip()
    rua = bool(tags.get("rua", "").strip())
    src = f" (from {org})" if inherited else ""
    if p not in ("none", "quarantine", "reject"):
        return Check("DMARC", FAIL, f"policy p={p or '(missing)'}{src} is not valid",
                     "set p=none, p=quarantine or p=reject", record=rec)
    if len(order) < 2 or order[1] != "p":
        return Check("DMARC", WARN, f"p= is not the first tag after v=DMARC1{src} - strict receivers ignore the "
                     "record", 'write it as "v=DMARC1; p=...; ..."', record=rec)
    if p == "none":
        return Check("DMARC", WARN, f"p=none{src} - fake mail is reported" + ("" if rua else " (but no rua= address, "
                     "so to nobody)") + " and still delivered", "move to p=quarantine, then p=reject, once reports "
                     "look clean", record=rec)
    if not pct.isdigit() or not 0 <= int(pct) <= 100:
        return Check("DMARC", WARN, f"pct={pct} is not a number from 0 to 100{src}", "fix pct or remove it",
                     record=rec)
    if int(pct) < 100:
        return Check("DMARC", WARN, f"p={p}{src} but only for {pct}% of mail", "raise pct to 100", record=rec)
    if not inherited and sp == "none":
        return Check("DMARC", WARN, f"p={p}, but sp=none leaves every subdomain open to fake mail",
                     "remove sp= or set it to quarantine / reject", record=rec)
    if not rua:
        return Check("DMARC", WARN, f"p={p}{src}, but no rua= address - nobody sees who sends mail as you",
                     "add rua=mailto:<address> to receive the daily reports", record=rec)
    return Check("DMARC", PASS, f"p={p}{src}, reports go to the rua= address", record=rec)


def check_dkim(domain: str, txt: Lookup, selectors=DKIM_SELECTORS) -> Check:
    found = []
    for s in selectors:
        try:
            recs = txt(f"{s}._domainkey.{domain}")
        except Exception:  # noqa: BLE001 - a missing selector is the normal case
            continue
        for r in recs:
            tags = parse_tags(r)
            if ("p" in tags and tags.get("v", "DKIM1").upper() == "DKIM1") or str(r).lower().startswith("v=dkim1"):
                found.append((s, tags.get("p", "")))
                break
        if found and found[-1][1]:
            break                                   # one live key is enough - no need to ask every selector
    live = [s for s, p in found if p]
    if live:
        return Check("DKIM", PASS, f"signing key found (selector: {', '.join(live[:3])})")
    if found:
        return Check("DKIM", WARN, f"selector {found[0][0]} exists but its key is empty (revoked)",
                     "publish the current key from your mail provider")
    return Check("DKIM", WARN, "no DKIM key under the usual selectors (it may use a custom one)",
                 "switch on DKIM signing in your mail provider and publish its key")


def check_mta_sts(domain: str, txt: Lookup) -> Check:
    try:
        ok = any(str(t).lower().startswith("v=stsv1") for t in txt(f"_mta-sts.{domain}"))
    except Exception as e:  # noqa: BLE001 - not asked (DNS error / time budget) is not "not published"
        return Check("MTA-STS", WARN, f"could not read the record ({type(e).__name__})", "run the check again")
    return Check("MTA-STS", PASS if ok else INFO, "published" if ok else "not published (optional)",
                 "" if ok else "optional: MTA-STS makes senders use TLS when delivering to you")


def check_tls_rpt(domain: str, txt: Lookup) -> Check:
    try:
        ok = any(str(t).lower().startswith("v=tlsrptv1") for t in txt(f"_smtp._tls.{domain}"))
    except Exception as e:  # noqa: BLE001 - not asked (DNS error / time budget) is not "not published"
        return Check("TLS-RPT", WARN, f"could not read the record ({type(e).__name__})", "run the check again")
    return Check("TLS-RPT", PASS if ok else INFO, "published" if ok else "not published (optional)",
                 "" if ok else "optional: TLS-RPT sends you reports when TLS delivery fails")


# ---------------------------------------------------------------- DNS
def dns_lookups(timeout: float = 3.0) -> tuple[Lookup, Lookup]:
    """(txt, mx) backed by dnspython. A name that does not exist answers []."""
    import dns.resolver

    r = dns.resolver.Resolver()
    r.lifetime = timeout

    def _ask(name, kind):
        try:
            return r.resolve(name, kind)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []

    def txt(name: str) -> list:
        return [b"".join(a.strings).decode("utf-8", "replace") for a in _ask(name, "TXT")]

    def mx(name: str) -> list:
        return [str(a.exchange).rstrip(".").lower() for a in _ask(name, "MX")]

    return txt, mx


def with_deadline(fn: Lookup, deadline: float) -> Lookup:
    """A lookup that refuses once the domain's time budget is spent (dead DNS cannot stall a run for minutes)."""
    def ask(name):
        if time.monotonic() > deadline:
            raise TimeoutError("time budget for this domain is spent")
        return fn(name)
    return ask


def check_domain(domain: str, *, txt: Lookup | None = None, mx: Lookup | None = None,
                 budget_s: float = 40.0) -> Report:
    """Every check for one domain. The DNS questions share one time budget (`budget_s`); what is left unasked when it
    runs out is graded like a DNS error, never as a pass."""
    d = clean_domain(domain)
    if txt is None or mx is None:
        t, m = dns_lookups()
        txt, mx = txt or t, mx or m
    end = time.monotonic() + budget_s
    txt, mx = with_deadline(txt, end), with_deadline(mx, end)
    rep = Report(d)
    rep.checks = [check_mx(d, mx), check_spf(d, txt), check_dmarc(d, txt), check_dkim(d, txt),
                  check_mta_sts(d, txt), check_tls_rpt(d, txt)]
    return rep


def text_report(rep: Report) -> str:
    mark = {PASS: "OK  ", WARN: "WARN", FAIL: "FAIL", INFO: "--  "}
    lines = [f"{rep.domain}: grade {rep.grade} ({rep.score}/100)", ""]
    for c in rep.checks:
        lines.append(f"  [{mark.get(c.status, c.status)}] {c.name:8} {c.detail}")
        if c.fix and c.status in (WARN, FAIL):
            lines.append(f"             fix: {c.fix}")
    return "\n".join(lines)
