# Contributing

The most useful contributions, in order:

1. **A domain it grades wrong.** Open an issue with the domain (or the DNS records) and what you expected.
2. **A failing test** in `tests/` that shows the case - tests never touch the network; they pass DNS answers in.
3. **DKIM selectors** used by mail providers that are missing from `DKIM_SELECTORS`.

Before a pull request:

```console
python -m pip install -e ".[test]"
python -m pytest -q
python tests/stress.py
```

The tool stays read-only: it asks DNS questions and never connects to a mail server or sends mail.
