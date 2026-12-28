from typing import Any

import dns.exception
import dns.resolver

from config import MAX_SUBDOMAINS
from modules.domain_lookup import InvestigationError, normalize_domain


def verify_subdomains(domain: str, supplied: str) -> dict[str, Any]:
    root = normalize_domain(domain)
    candidates = [line.strip().lower().rstrip(".") for line in supplied.splitlines() if line.strip()]
    if not candidates:
        raise InvestigationError("Enter one or more subdomains to verify.")
    if len(candidates) > MAX_SUBDOMAINS:
        raise InvestigationError(f"Verify no more than {MAX_SUBDOMAINS} names per request.")
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 3
    results = []
    seen: set[str] = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        try:
            candidate = normalize_domain(candidate)
        except InvestigationError:
            results.append({"name": candidate, "status": "invalid", "addresses": [], "note": "Invalid hostname."})
            continue
        if candidate == root or not candidate.endswith("." + root):
            results.append({"name": candidate, "status": "invalid", "addresses": [], "note": "Outside supplied root domain."})
            continue
        addresses: set[str] = set()
        errors: list[str] = []
        for record_type in ("A", "AAAA"):
            try:
                answer = resolver.resolve(candidate, record_type, raise_on_no_answer=False)
                if answer.rrset:
                    addresses.update(record.to_text() for record in answer)
            except dns.resolver.NXDOMAIN:
                errors.append("NXDOMAIN")
            except (dns.exception.Timeout, dns.resolver.LifetimeTimeout):
                errors.append("timeout")
            except dns.exception.DNSException:
                errors.append("DNS error")
        if addresses:
            status, note = "active", "Public DNS address record found."
        elif "timeout" in errors:
            status, note = "unresolved", "DNS response timed out; status is inconclusive."
        else:
            status, note = "inactive", "No A or AAAA record was found."
        results.append({"name": candidate, "status": status, "addresses": sorted(addresses), "note": note})
    return {"domain": root, "results": results}
