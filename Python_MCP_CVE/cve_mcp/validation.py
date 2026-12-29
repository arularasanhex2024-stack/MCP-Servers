"""Input validation. Anything that reaches a URL, a query or a request body passes through here first."""

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Iterable

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
GHSA_RE = re.compile(r"^GHSA(-[2-9cfghjmpqrvwx]{4}){3}$", re.IGNORECASE)
CWE_RE = re.compile(r"^(?:CWE-)?(\d{1,5})$", re.IGNORECASE)
OSV_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{1,120}$")
VENDOR_PRODUCT_RE = re.compile(r"^[a-z0-9_.\-+~%!]{1,100}$")
PACKAGE_RE = re.compile(r"^[A-Za-z0-9@/_.\-+:]{1,214}$")
VERSION_RE = re.compile(r"^[A-Za-z0-9_.\-+~:!]{1,100}$")
CPE23_RE = re.compile(r"^cpe:2\.3:[aho*\-]:[A-Za-z0-9_.\-+~%!*?\\:]{0,480}$")
PURL_RE = re.compile(r"^pkg:[a-z0-9.+\-]+/\S{1,300}$")
CVSS_METRIC_RE = re.compile(r"^[A-Za-z]{1,3}:[A-Za-z]{1,10}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class ValidationError(ValueError):
    """Bad input. Reported to the caller as a clear message, never as a crash."""


def _show(value: object) -> str:
    text = repr(value)
    return text if len(text) <= 60 else text[:57] + "..."


def cve_id(value: object, field: str = "cve_id") -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string such as CVE-2021-44228")
    v = value.strip().upper()
    if not CVE_RE.match(v):
        raise ValidationError(
            f"Invalid {field} {_show(value)}: expected CVE-YYYY-NNNN (a 4-digit year, then 4 or more digits)"
        )
    return v


def cve_list(value: object, field: str = "cve_id", max_items: int = 50) -> list[str]:
    """One ID, a comma/space separated string, or a list. De-duplicated, order kept."""
    if isinstance(value, str):
        parts: Iterable[object] = [p for p in re.split(r"[,\s]+", value.strip()) if p]
    elif isinstance(value, (list, tuple)):
        parts = value
    else:
        raise ValidationError(f"{field} must be a CVE ID or a list of CVE IDs")
    out: list[str] = []
    for part in parts:
        cve = cve_id(part, field)
        if cve not in out:
            out.append(cve)
    if not out:
        raise ValidationError(f"{field} must contain at least one CVE ID")
    if len(out) > max_items:
        raise ValidationError(f"{field} may contain at most {max_items} CVE IDs (got {len(out)})")
    return out


def ghsa_id(value: object, field: str = "id") -> str:
    if not isinstance(value, str) or not GHSA_RE.match(value.strip()):
        raise ValidationError(f"Invalid {field} {_show(value)}: expected GHSA-xxxx-xxxx-xxxx")
    parts = value.strip().split("-")
    return "GHSA-" + "-".join(p.lower() for p in parts[1:])


def advisory_id(value: object, field: str = "id") -> tuple[str, str]:
    """('ghsa', 'GHSA-...') or ('cve', 'CVE-...')."""
    if isinstance(value, str) and value.strip().upper().startswith("CVE-"):
        return "cve", cve_id(value, field)
    return "ghsa", ghsa_id(value, field)


def cwe_number(value: object, field: str = "cwe_id") -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str) or not (m := CWE_RE.match(value.strip())):
        raise ValidationError(f"Invalid {field} {_show(value)}: expected CWE-NNN or a number")
    return int(m.group(1))


def osv_id(value: object, field: str = "id") -> str:
    if not isinstance(value, str) or not OSV_ID_RE.match(value.strip()):
        raise ValidationError(f"Invalid {field} {_show(value)}: expected an OSV/GHSA/CVE style identifier")
    return value.strip()


def ip_address(value: object, field: str = "ip") -> str:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        raise ValidationError(f"Invalid {field} {_show(value)}: not an IPv4/IPv6 address") from None
    if not ip.is_global:
        raise ValidationError(f"{field} {ip} is not a public address; Shodan only knows public hosts")
    return str(ip)


def bounded_int(value: object, name: str, default: int, minimum: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an integer between {minimum} and {maximum}")
    if not minimum <= value <= maximum:
        raise ValidationError(f"{name} must be between {minimum} and {maximum} (got {value})")
    return value


def probability(value: object, name: str) -> float:
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ValidationError(f"{name} must be a number between 0 and 1") from None
    if not 0.0 <= number <= 1.0:
        raise ValidationError(f"{name} must be between 0 and 1 (got {number})")
    return number


def text(value: object, field: str, max_len: int = 200) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string")
    v = value.strip()
    if not v:
        raise ValidationError(f"{field} must not be empty")
    if len(v) > max_len:
        raise ValidationError(f"{field} is too long ({len(v)} characters, maximum {max_len})")
    if _CONTROL.search(v):
        raise ValidationError(f"{field} contains control characters")
    return v


def choice(value: object, allowed: Iterable[str], field: str) -> str:
    """Case-insensitive match against `allowed`; returns the canonical spelling."""
    allowed = list(allowed)
    if isinstance(value, str):
        lookup = {a.lower(): a for a in allowed}
        if value.strip().lower() in lookup:
            return lookup[value.strip().lower()]
    raise ValidationError(f"Invalid {field} {_show(value)}: choose one of {', '.join(allowed)}")


def vendor_or_product(value: object, field: str) -> str:
    v = text(value, field, 100).lower().replace(" ", "_")
    if not VENDOR_PRODUCT_RE.match(v):
        raise ValidationError(
            f"Invalid {field} {_show(value)}: use the CPE spelling (letters, digits, _ . - + ~). "
            "Find it with cpe_search."
        )
    return v


def package_name(value: object, field: str = "package") -> str:
    v = text(value, field, 214)
    if not PACKAGE_RE.match(v):
        raise ValidationError(f"Invalid {field} {_show(value)}")
    return v


def version_string(value: object, field: str = "version") -> str:
    v = text(value, field, 100)
    if not VERSION_RE.match(v):
        raise ValidationError(f"Invalid {field} {_show(value)}")
    return v


def cpe23(value: object, field: str = "cpe") -> str:
    v = text(value, field, 500)
    if not CPE23_RE.match(v):
        raise ValidationError(f"Invalid {field} {_show(value)}: expected a CPE 2.3 string such as cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*")
    return v


def purl(value: object, field: str = "purl") -> str:
    v = text(value, field, 400)
    if not PURL_RE.match(v):
        raise ValidationError(f"Invalid {field} {_show(value)}: expected a package URL such as pkg:npm/lodash@4.17.15")
    return v


def parse_date(value: object, field: str) -> datetime:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be an ISO-8601 date such as 2024-01-31")
    s = value.strip()
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError(f"Invalid {field} {_show(value)}: use an ISO-8601 date such as 2024-01-31") from None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def date_range(start: object, end: object, max_days: int = 120) -> tuple[datetime, datetime] | None:
    """NVD needs both ends together and allows at most 120 days."""
    if start is None and end is None:
        return None
    if start is None or end is None:
        raise ValidationError("start_date and end_date must be given together (NVD needs both ends of a range)")
    s, e = parse_date(start, "start_date"), parse_date(end, "end_date")
    if s >= e:
        raise ValidationError("start_date must be earlier than end_date")
    if e - s > timedelta(days=max_days):
        raise ValidationError(f"The date range is limited to {max_days} days")
    return s, e


def nvd_time(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")
