import ipaddress
import socket
import ssl
from typing import Any

import dns.exception
import dns.resolver

from config import REQUEST_TIMEOUT
from modules.domain_lookup import InvestigationError, normalize_domain

_REQUIRED_HEADERS = {
    "strict-transport-security": ("HSTS", 5),
    "content-security-policy": ("Content-Security-Policy", 5),
    "x-content-type-options": ("X-Content-Type-Options", 5),
    "x-frame-options": ("X-Frame-Options", 5),
}


def assess_domain(domain: str) -> dict[str, Any]:
    normalized = normalize_domain(domain)
    findings: list[dict[str, str | int]] = []
    addresses, dns_confirmed = _resolve_public(normalized)
    if not addresses:
        if dns_confirmed:
            findings.append(_finding("high", 25, "No public address record", "No globally routable A/AAAA address was observed.", "Check the domain's public A/AAAA records and authoritative DNS configuration.", "verified"))
        else:
            findings.append(_finding("info", 0, "Address lookup inconclusive", "The DNS resolver did not provide enough information to confirm public A/AAAA records.", "Repeat the assessment when DNS resolution is available.", "informational"))

    nameservers = _lookup_dns_records(normalized, "NS")
    if nameservers is not None and not nameservers:
        findings.append(_finding("high", 15, "Nameserver records not observed", "No NS records were returned for the domain.", "Configure authoritative nameservers at the registrar and verify delegation.", "verified"))
    elif nameservers is None:
        findings.append(_finding("info", 0, "Nameserver lookup inconclusive", "DNS did not provide a conclusive NS response.", "Repeat the assessment when DNS resolution is available.", "informational"))

    records = _lookup_txt(normalized)
    if records is not None and not any(record.lower().startswith("v=spf1") for record in records):
        findings.append(_finding("medium", 10, "SPF record not observed", "No SPF policy was found in the domain's TXT records.", "Publish an SPF policy that matches your legitimate mail senders.", "verified"))
    elif records is None:
        findings.append(_finding("info", 0, "SPF lookup inconclusive", "DNS did not provide a conclusive TXT response for the domain.", "Repeat the assessment when DNS resolution is available.", "informational"))
    dmarc = _lookup_txt("_dmarc." + normalized)
    if dmarc is not None and not any(record.lower().startswith("v=dmarc1") for record in dmarc):
        findings.append(_finding("medium", 10, "DMARC record not observed", "No DMARC policy was found at _dmarc." + normalized + ".", "Publish a DMARC policy and progress from monitoring to enforcement after validating mail flows.", "verified"))
    elif dmarc is None:
        findings.append(_finding("info", 0, "DMARC lookup inconclusive", "DNS did not provide a conclusive TXT response for the DMARC hostname.", "Repeat the assessment when DNS resolution is available.", "informational"))

    web = _probe_https(normalized, addresses)
    if web["status"] == "invalid_tls":
        findings.append(_finding("high", 25, "TLS certificate validation failed", web["tls_note"], "Renew or replace the certificate with a trusted, valid certificate covering this hostname.", "verified"))
    elif web["status"] == "unavailable":
        findings.append(_finding("high", 25, "HTTPS unavailable", web["tls_note"], "Enable HTTPS on the public web service and configure a trusted certificate.", "verified"))
    elif web["status"] == "inconclusive":
        findings.append(_finding("info", 0, "HTTPS status inconclusive", web["tls_note"], "Repeat the check from a network that can reach the public host.", "informational"))
    if web["status"] == "valid" and web["headers_available"]:
        for key, (label, points) in _REQUIRED_HEADERS.items():
            if key not in web["headers"]:
                findings.append(_finding("low", points, f"{label} header not observed", f"The HTTPS response did not include {label}.", f"Review whether {label} is appropriate and configure it on the web server.", "verified"))

    score = min(100, sum(int(item["points"]) for item in findings))
    level = "Low" if score < 25 else "Medium" if score < 50 else "High" if score < 75 else "Critical"
    if not findings:
        findings.append(_finding("info", 0, "No assessed issues observed", "The limited checks did not identify the listed configuration concerns.", "Continue routine security review; this result is not a comprehensive security audit.", "informational"))
    return {
        "domain": normalized,
        "score": score,
        "level": level,
        "findings": findings,
        "addresses": addresses,
        "limitations": "A point-in-time, non-intrusive configuration review only; it does not test application vulnerabilities or prove compromise.",
    }


def _finding(severity: str, points: int, title: str, detail: str, recommendation: str, evidence: str) -> dict[str, str | int]:
    return {
        "severity": severity,
        "points": points,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
        "evidence": evidence,
    }


def _resolve_public(domain: str) -> tuple[list[str], bool]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = REQUEST_TIMEOUT
    resolver.lifetime = REQUEST_TIMEOUT
    addresses: set[str] = set()
    completed_queries = 0
    for record_type in ("A", "AAAA"):
        try:
            answer = resolver.resolve(domain, record_type, raise_on_no_answer=False)
            completed_queries += 1
            for record in answer:
                address = ipaddress.ip_address(record.to_text())
                if address.is_global:
                    addresses.add(str(address))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            completed_queries += 1
        except (dns.exception.DNSException, OSError):
            continue
    return sorted(addresses), completed_queries == 2


def _lookup_txt(name: str) -> list[str] | None:
    return _lookup_dns_records(name, "TXT")


def _lookup_dns_records(name: str, record_type: str) -> list[str] | None:
    resolver = dns.resolver.Resolver()
    resolver.timeout = REQUEST_TIMEOUT
    resolver.lifetime = REQUEST_TIMEOUT
    try:
        answer = resolver.resolve(name, record_type, raise_on_no_answer=False)
        if answer.rrset is None:
            return []
        return [
            record.to_text().strip('"') if record_type == "TXT" else record.to_text()
            for record in answer
        ]
    except dns.resolver.NoAnswer:
        return []
    except (dns.exception.DNSException, OSError):
        return None


def _probe_https(domain: str, addresses: list[str]) -> dict[str, Any]:
    if not addresses:
        return {"status": "inconclusive", "tls_note": "HTTPS could not be checked because no public address resolved.", "headers": {}, "headers_available": False}
    context = ssl.create_default_context()
    errors: list[str] = []
    refused = False
    for address in addresses[:2]:
        raw_socket = None
        tls_socket = None
        try:
            raw_socket = socket.create_connection((address, 443), timeout=REQUEST_TIMEOUT)
            tls_socket = context.wrap_socket(raw_socket, server_hostname=domain)
            tls_socket.settimeout(REQUEST_TIMEOUT)
            request = (
                f"GET / HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: CyberTrace/1.0\r\n"
                "Accept: */*\r\nConnection: close\r\nRange: bytes=0-0\r\n\r\n"
            )
            tls_socket.sendall(request.encode("ascii"))
            response = _read_headers(tls_socket)
            return {
                "status": "valid",
                "tls_note": None if response is not None else "TLS is valid, but no complete HTTP response headers were received.",
                "headers": response or {},
                "headers_available": response is not None,
            }
        except ssl.SSLCertVerificationError:
            return {
                "status": "invalid_tls",
                "tls_note": "TLS connection failed certificate validation.",
                "headers": {},
                "headers_available": False,
            }
        except ConnectionRefusedError:
            refused = True
        except (OSError, ssl.SSLError, TimeoutError):
            errors.append("HTTPS could not be confirmed because the connection failed or timed out.")
        finally:
            if tls_socket:
                tls_socket.close()
            elif raw_socket:
                raw_socket.close()
    if refused and not errors:
        return {
            "status": "unavailable",
            "tls_note": "The public host refused a connection on HTTPS port 443.",
            "headers": {},
            "headers_available": False,
        }
    return {
        "status": "inconclusive",
        "tls_note": errors[0] if errors else "HTTPS could not be confirmed.",
        "headers": {},
        "headers_available": False,
    }


def _read_headers(sock: ssl.SSLSocket) -> dict[str, str] | None:
    data = bytearray()
    while b"\r\n\r\n" not in data and len(data) < 16384:
        chunk = sock.recv(min(2048, 16384 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    if b"\r\n\r\n" not in data:
        return None
    header_block = bytes(data).split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
    lines = header_block.split("\r\n")[1:]
    headers: dict[str, str] = {}
    for line in lines:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return headers
