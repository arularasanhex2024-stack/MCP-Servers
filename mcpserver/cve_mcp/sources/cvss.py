"""CVSS vector parsing and CVSS v3.x base-score calculation (offline).

CVSS v4.0 vectors are parsed and explained, but no v4.0 score is computed: FIRST's v4.0 score comes from a
lookup over 270 "macro vectors" that is not reproduced here, and an approximate number would be misleading.
Use the v4.0 score NVD or the vendor publishes.
"""

import math
from typing import Any

from .. import validation as v
from ..models import success
from ..tooling import tool

SOURCE = "cvss-local"

V3_NAMES = {"AV": "Attack Vector", "AC": "Attack Complexity", "PR": "Privileges Required", "UI": "User Interaction",
            "S": "Scope", "C": "Confidentiality Impact", "I": "Integrity Impact", "A": "Availability Impact"}
V3_VALUES: dict[str, dict[str, tuple[str, str]]] = {
    "AV": {"N": ("Network", "Exploitable remotely over the network"), "A": ("Adjacent", "Exploitable from an adjacent network (Bluetooth, WiFi, same segment)"),
           "L": ("Local", "Requires local access to the target system"), "P": ("Physical", "Requires physical access to the target device")},
    "AC": {"L": ("Low", "No specialized conditions needed"), "H": ("High", "Requires specific conditions beyond attacker control")},
    "PR": {"N": ("None", "No privileges required"), "L": ("Low", "Requires basic user privileges"), "H": ("High", "Requires admin/root privileges")},
    "UI": {"N": ("None", "No user interaction required"), "R": ("Required", "A user must take some action")},
    "S": {"U": ("Unchanged", "Impact limited to the vulnerable component"), "C": ("Changed", "Impact extends beyond the vulnerable component")},
    "C": {"N": ("None", "No confidentiality impact"), "L": ("Low", "Some restricted information disclosed"), "H": ("High", "Total confidentiality compromise")},
    "I": {"N": ("None", "No integrity impact"), "L": ("Low", "Some data can be modified"), "H": ("High", "Total integrity compromise")},
    "A": {"N": ("None", "No availability impact"), "L": ("Low", "Reduced performance or partial disruption"), "H": ("High", "Total denial of service")},
}
V3_TEMPORAL_ENV = {"E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"}

V4_NAMES = {"AV": "Attack Vector", "AC": "Attack Complexity", "AT": "Attack Requirements", "PR": "Privileges Required",
            "UI": "User Interaction", "VC": "Confidentiality (Vulnerable)", "VI": "Integrity (Vulnerable)",
            "VA": "Availability (Vulnerable)", "SC": "Confidentiality (Subsequent)", "SI": "Integrity (Subsequent)",
            "SA": "Availability (Subsequent)"}
V4_VALUES: dict[str, dict[str, tuple[str, str]]] = {
    "AV": V3_VALUES["AV"],
    "AC": {"L": ("Low", "No specialized conditions needed"), "H": ("High", "Requires specific conditions")},
    "AT": {"N": ("None", "No additional attack requirements"), "P": ("Present", "Deployment or execution conditions must exist")},
    "PR": V3_VALUES["PR"],
    "UI": {"N": ("None", "No user interaction required"), "P": ("Passive", "User action not directly tied to the exploit"), "A": ("Active", "User must actively interact")},
    **{k: {"N": ("None", f"No {w} impact"), "L": ("Low", f"Some {w} impact"), "H": ("High", f"Total {w} loss")}
       for k, w in (("VC", "confidentiality (vulnerable system)"), ("VI", "integrity (vulnerable system)"), ("VA", "availability (vulnerable system)"),
                    ("SC", "confidentiality (subsequent systems)"), ("SI", "integrity (subsequent systems)"), ("SA", "availability (subsequent systems)"))},
}


def severity(score: float | None) -> str | None:
    if score is None:
        return None
    if score == 0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def _roundup_31(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def _roundup_30(x: float) -> float:
    return math.ceil(x * 10) / 10


def v3_base_score(m: dict[str, str], version: str) -> float:
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
    ac = {"L": 0.77, "H": 0.44}[m["AC"]]
    changed = m["S"] == "C"
    pr = ({"N": 0.85, "L": 0.68, "H": 0.5} if changed else {"N": 0.85, "L": 0.62, "H": 0.27})[m["PR"]]
    ui = {"N": 0.85, "R": 0.62}[m["UI"]]
    cia = {"N": 0.0, "L": 0.22, "H": 0.56}
    iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    expl = 8.22 * av * ac * pr * ui
    rnd = _roundup_31 if version == "3.1" else _roundup_30
    return rnd(min((1.08 if changed else 1.0) * (impact + expl), 10.0))


def _metrics(vector: str) -> tuple[str, dict[str, str]]:
    parts = vector.split("/")
    head = parts[0]
    if head not in ("CVSS:3.0", "CVSS:3.1", "CVSS:4.0"):
        raise v.ValidationError("Invalid CVSS vector: it must start with CVSS:3.0/, CVSS:3.1/ or CVSS:4.0/")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if not v.CVSS_METRIC_RE.match(part):
            raise v.ValidationError(f"Invalid CVSS metric {part[:20]!r}: expected KEY:VALUE")
        key, val = part.split(":")
        if key in metrics:
            raise v.ValidationError(f"CVSS metric {key} appears twice")
        metrics[key] = val
    return head.removeprefix("CVSS:"), metrics


def _summary_v3(m: dict[str, str]) -> str:
    bits = {"N": "remotely exploitable", "A": "exploitable from an adjacent network", "L": "requires local access", "P": "requires physical access"}[m["AV"]]
    out = [bits]
    out.append("low attack complexity" if m["AC"] == "L" else "high attack complexity")
    out.append({"N": "no privileges needed", "L": "low privileges needed", "H": "high privileges needed"}[m["PR"]])
    out.append("no user interaction" if m["UI"] == "N" else "user interaction required")
    lost = [n for k, n in (("C", "confidentiality"), ("I", "integrity"), ("A", "availability")) if m[k] == "H"]
    if lost:
        out.append("causing full loss of " + ", ".join(lost))
    return ", ".join(out) + "."


@tool
async def cvss_parse(vector: str) -> dict[str, Any]:
    """Explain a CVSS vector string metric by metric. Computes the base score for v3.0 / v3.1 vectors; v4.0 vectors are explained but not scored."""
    text = v.text(vector, "vector", 300)
    version, m = _metrics(text)
    v4 = version == "4.0"
    names, table = (V4_NAMES, V4_VALUES) if v4 else (V3_NAMES, V3_VALUES)
    missing = [k for k in names if k not in m]
    if missing:
        raise v.ValidationError(f"CVSS {version} vector is missing base metric(s): {', '.join(missing)}")
    rows = []
    for key in names:
        value = m[key]
        if value not in table[key]:
            raise v.ValidationError(f"Invalid value {value!r} for CVSS metric {key}")
        label, desc = table[key][value]
        rows.append({"metric": names[key], "key": key, "value": value, "label": label, "description": desc})
    data: dict[str, Any] = {"version": version, "vector": text, "metrics": rows}
    if v4:
        data.update(base_score=None, severity=None,
                    score_note="CVSS 4.0 scores need FIRST's macro-vector tables, which are not built in. Use the score published by NVD or the vendor.")
        lost = [n for k, n in (("VC", "confidentiality"), ("VI", "integrity"), ("VA", "availability")) if m[k] == "H"]
        data["summary"] = ("remotely exploitable" if m["AV"] == "N" else "needs local, adjacent or physical access") + (
            f", total loss of {', '.join(lost)} on the vulnerable system" if lost else "") + "."
    else:
        score = v3_base_score(m, version)
        data.update(base_score=score, severity=severity(score), summary=_summary_v3(m))
        if any(k in m for k in V3_TEMPORAL_ENV):
            data["score_note"] = "Temporal and environmental metrics were ignored; base score only."
    return success(SOURCE, data)
