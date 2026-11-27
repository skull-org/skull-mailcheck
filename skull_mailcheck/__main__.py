"""skull-mailcheck - grade the email security of one or more domains.

    python -m skull_mailcheck example.com [more.com ...] [--json]

Exit code: 0 when every domain has SPF and DMARC in place, 1 when one fails, 2 on bad input.
"""
from __future__ import annotations

import json
import sys

from skull_mailcheck.check import FAIL, check_domain, text_report


def main(argv: list | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in args
    names = [a for a in args if not a.startswith("-")]
    if not names or "-h" in args or "--help" in args:
        print(__doc__.strip())
        return 0 if names or "-h" in args or "--help" in args else 2
    worst, out = 0, []
    for n in names:
        try:
            rep = check_domain(n)
        except ValueError as e:
            print(str(e), file=sys.stderr)
            worst = 2
            continue
        except Exception as e:  # noqa: BLE001 - DNS down, no resolver ...
            print(f"{n}: could not check ({type(e).__name__}: {e})", file=sys.stderr)
            worst = max(worst, 1)
            continue
        if any(c.status == FAIL and c.name in ("SPF", "DMARC") for c in rep.checks):
            worst = max(worst, 1)
        out.append(rep.to_dict() if as_json else text_report(rep))
    if as_json:
        print(json.dumps(out if len(out) != 1 else out[0], indent=2))
    else:
        print("\n\n".join(out))
    return worst


if __name__ == "__main__":
    sys.exit(main())
