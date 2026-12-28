from typing import Any

import dns.exception
import dns.resolver

from modules.domain_lookup import InvestigationError, normalize_domain

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")


def lookup_dns(domain: str) -> dict[str, Any]:
    normalized = normalize_domain(domain)
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5
    answers: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    for record_type in RECORD_TYPES:
        try:
            answer = resolver.resolve(normalized, record_type, raise_on_no_answer=False)
            answers[record_type] = [record.to_text().strip('"') for record in answer]
            if answer.rrset is None:
                errors[record_type] = "No record returned."
        except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            errors[record_type] = "Domain does not resolve or nameservers did not answer."
            answers[record_type] = []
        except dns.resolver.NoAnswer:
            errors[record_type] = "No record returned."
            answers[record_type] = []
        except (dns.exception.Timeout, dns.resolver.LifetimeTimeout):
            errors[record_type] = "DNS lookup timed out."
            answers[record_type] = []
        except dns.exception.DNSException as exc:
            errors[record_type] = f"DNS lookup failed ({type(exc).__name__})."
            answers[record_type] = []
    return {"domain": normalized, "records": answers, "errors": errors}
