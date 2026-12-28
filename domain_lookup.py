import json
import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests

from config import REQUEST_TIMEOUT

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class InvestigationError(ValueError):
    """A user-correctable investigation input or network error."""


def normalize_domain(value: str) -> str:
    if not isinstance(value, str):
        raise InvestigationError("Enter a valid domain name.")
    candidate = value.strip().rstrip(".").lower()
    if not candidate or len(candidate) > 253 or any(c in candidate for c in "/\\:@?#"):
        raise InvestigationError("Enter a hostname only, such as example.org.")
    try:
        ascii_domain = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvestigationError("The domain name is not valid.") from exc
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not _LABEL.fullmatch(label) for label in labels):
        raise InvestigationError("Enter a valid fully qualified domain name.")
    try:
        ipaddress.ip_address(ascii_domain)
    except ValueError:
        return ascii_domain
    raise InvestigationError("IP addresses are not accepted; enter a domain name.")


def lookup_domain(domain: str) -> dict[str, Any]:
    normalized = normalize_domain(domain)
    result: dict[str, Any] = {
        "domain": normalized,
        "rdap": None,
        "rdap_note": None,
    }
    try:
        response = requests.get(
            f"https://rdap.org/domain/{normalized}",
            headers={"Accept": "application/rdap+json", "User-Agent": "CyberTrace/1.0"},
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            stream=True,
        )
        if response.is_redirect:
            location = response.headers.get("Location")
            source_url = response.url
            response.close()
            referral = _validated_rdap_referral(source_url, location, normalized)
            if referral is None:
                result["rdap_note"] = "RDAP registry referral was rejected by the safe-request checks."
                return result
            response = requests.get(
                referral,
                headers={"Accept": "application/rdap+json", "User-Agent": "CyberTrace/1.0"},
                timeout=(3, REQUEST_TIMEOUT),
                allow_redirects=False,
                stream=True,
            )
        if response.status_code == 200:
            body = bytearray()
            for chunk in response.iter_content(chunk_size=16384):
                body.extend(chunk)
                if len(body) > 1024 * 1024:
                    result["rdap_note"] = "RDAP response exceeded the 1 MiB safety limit."
                    break
            else:
                data = json.loads(body)
                result["rdap"] = _parse_rdap(data)
        elif response.status_code == 404:
            result["rdap_note"] = "No RDAP record was returned for this domain."
        elif 300 <= response.status_code < 400:
            result["rdap_note"] = "RDAP referred the query to another registry; redirects are not followed automatically."
        else:
            result["rdap_note"] = f"RDAP service returned HTTP {response.status_code}."
    except (requests.RequestException, ValueError) as exc:
        result["rdap_note"] = f"RDAP data is unavailable: {type(exc).__name__}."
    finally:
        if "response" in locals():
            response.close()
    return result


def _validated_rdap_referral(base_url: str, location: str | None, domain: str) -> str | None:
    if not location:
        return None
    try:
        parsed = urlsplit(urljoin(base_url, location))
        port = parsed.port
    except ValueError:
        return None
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username
        or parsed.password
        or port not in (None, 443)
        or parsed.query
        or parsed.fragment
        or not parsed.path.rstrip("/").lower().endswith("/domain/" + domain.lower())
    ):
        return None
    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass
    try:
        resolved = {
            ipaddress.ip_address(item[4][0])
            for item in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
        }
    except (OSError, ValueError):
        return None
    if not resolved or any(not address.is_global for address in resolved):
        return None
    return urlunsplit(("https", parsed.netloc, parsed.path, "", ""))


def _parse_rdap(data: dict[str, Any]) -> dict[str, Any]:
    events: dict[str, str] = {}
    for event in data.get("events", []):
        action = event.get("eventAction", "")
        date = event.get("eventDate", "")
        if action and date:
            events[action] = date
    entities: list[str] = []
    for entity in data.get("entities", []):
        for item in entity.get("vcardArray", [None, []])[1]:
            if len(item) > 3 and item[0] == "fn" and item[3]:
                entities.append(str(item[3]))
    return {
        "registrar": ", ".join(dict.fromkeys(entities)) or "Not disclosed",
        "events": events,
        "nameservers": sorted(
            {
                str(server.get("ldhName", "")).lower()
                for server in data.get("nameservers", [])
                if server.get("ldhName")
            }
        ),
        "status": data.get("status", []),
        "handle": data.get("handle"),
    }
