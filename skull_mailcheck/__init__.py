"""skull-mailcheck - grade a domain's email security (SPF, DMARC, DKIM, MX, MTA-STS, TLS-RPT) from public DNS."""
from skull_mailcheck.check import Check, Report, check_domain, clean_domain, text_report

__version__ = "0.1.0"
__all__ = ["Check", "Report", "check_domain", "clean_domain", "text_report", "__version__"]
