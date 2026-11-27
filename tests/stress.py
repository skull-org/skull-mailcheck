"""skull-mailcheck stress run: random and hostile DNS answers never crash a check or hang it.

    python tests/stress.py            (exit 0 = passed)
"""
import random
import string
import sys
import time

from skull_mailcheck import check as C

ALPHABET = string.printable + "é€\x00;=:~+-?"
PIECES = ["v=spf1", "v=DMARC1", "v=DKIM1", "include:", "redirect=", "-all", "~all", "+all", "?all", "p=", "rua=",
          "pct=", "a", "mx", "ptr", "exists:", ";", "=", " ", "ip4:1.2.3.4", "%{d}", "loop.test"]


def noise(r: random.Random) -> str:
    if r.random() < 0.5:
        return "".join(r.choice(ALPHABET) for _ in range(r.randint(0, 300)))
    return " ".join(r.choice(PIECES) + (r.choice(PIECES) if r.random() < 0.3 else "") for _ in range(r.randint(0, 40)))


def main() -> int:
    r = random.Random(20261127)
    t0 = time.time()
    n = 0
    for _ in range(3000):
        recs = {}

        def txt(name, recs=recs):
            if r.random() < 0.05:
                raise TimeoutError("random dns failure")
            if name not in recs:
                recs[name] = [noise(r) for _ in range(r.randint(0, 3))]
            return recs[name]

        def mx(name):
            if r.random() < 0.05:
                raise OSError("random dns failure")
            return [noise(r)[:60] for _ in range(r.randint(0, 3))]

        rep = C.check_domain("stress.test", txt=txt, mx=mx)
        assert 0 <= rep.score <= 100 and rep.grade in "ABCDF"
        assert len(rep.checks) == 6
        C.text_report(rep)
        rep.to_dict()
        n += 1
    # a chain of 50 includes must stop at the limit
    chain = {f"c{i}.test": [f"v=spf1 include:c{i + 1}.test -all"] for i in range(50)}
    assert C.spf_lookups_deep("v=spf1 include:c0.test -all", lambda x: chain.get(x, [])) <= 13
    for _ in range(2000):
        s = noise(r)
        try:
            C.clean_domain(s)
        except ValueError:
            pass
    took = time.time() - t0
    print(f"stress: {n} random domains checked, no crash, {took:.1f} s")
    return 0 if took < 300 else 1


if __name__ == "__main__":
    sys.exit(main())
