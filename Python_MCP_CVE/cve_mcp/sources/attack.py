"""CWE -> MITRE ATT&CK technique hints (a curated static map; no network)."""

from typing import Any

from .. import validation as v
from ..models import not_found, success
from ..tooling import tool

SOURCE = "attack-static"

TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1005": ("Data from Local System", "Collection"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.007": ("JavaScript", "Execution"),
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1078.001": ("Default Accounts", "Initial Access"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1090": ("Proxy", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1189": ("Drive-by Compromise", "Initial Access"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1203": ("Exploitation for Client Execution", "Execution"),
    "T1222": ("File and Directory Permissions Modification", "Defense Evasion"),
    "T1499": ("Endpoint Denial of Service", "Impact"),
    "T1530": ("Data from Cloud Storage", "Collection"),
    "T1552": ("Unsecured Credentials", "Credential Access"),
    "T1552.001": ("Credentials In Files", "Credential Access"),
    "T1557": ("Adversary-in-the-Middle", "Credential Access"),
    "T1566.002": ("Spearphishing Link", "Initial Access"),
}

CWE_TO_ATTACK: dict[int, list[str]] = {
    20: ["T1190"], 22: ["T1083", "T1005"], 77: ["T1059"], 78: ["T1059", "T1203"], 79: ["T1189", "T1059.007"],
    89: ["T1190"], 94: ["T1059", "T1203"], 119: ["T1203", "T1068"], 120: ["T1203", "T1068"], 125: ["T1005"],
    190: ["T1203"], 200: ["T1005", "T1530"], 269: ["T1068"], 276: ["T1222"], 287: ["T1078", "T1190"],
    306: ["T1190"], 312: ["T1552"], 327: ["T1557"], 352: ["T1189"], 362: ["T1068"], 400: ["T1499"],
    416: ["T1203", "T1068"], 434: ["T1190", "T1105"], 476: ["T1499"], 502: ["T1059", "T1190"], 522: ["T1552"],
    601: ["T1566.002"], 611: ["T1190", "T1005"], 639: ["T1078"], 732: ["T1222"], 787: ["T1203", "T1068"],
    798: ["T1078.001", "T1552.001"], 862: ["T1068"], 863: ["T1068"], 918: ["T1190", "T1090"], 1321: ["T1059"],
}


def _technique(tid: str) -> dict[str, str]:
    name, tactic = TECHNIQUES[tid]
    return {"id": tid, "name": name, "tactic": tactic, "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}"}


@tool
async def cve_to_attack(cwe_ids: list[str]) -> dict[str, Any]:
    """Map CWE IDs (for example the weaknesses from nvd_get) to likely MITRE ATT&CK techniques. A curated heuristic map of 36 common CWEs, not an official MITRE mapping."""
    if not isinstance(cwe_ids, list) or not cwe_ids:
        raise v.ValidationError("cwe_ids must be a non-empty list such as ['CWE-79', 'CWE-787']")
    if len(cwe_ids) > 50:
        raise v.ValidationError("cwe_ids may contain at most 50 entries")
    numbers = [v.cwe_number(c, "cwe_ids") for c in cwe_ids]
    seen: set[str] = set()
    techniques: list[dict[str, str]] = []
    unmapped: list[str] = []
    for n in dict.fromkeys(numbers):
        mapped = CWE_TO_ATTACK.get(n)
        if not mapped:
            unmapped.append(f"CWE-{n}")
            continue
        for tid in mapped:
            if tid not in seen:
                seen.add(tid)
                techniques.append(_technique(tid))
    note = "Heuristic map maintained in this project; verify against MITRE CAPEC/ATT&CK before relying on it."
    if not techniques:
        return not_found(SOURCE, "None of those CWEs is in the built-in ATT&CK map.", data={"unmapped": unmapped}, note=note)
    return success(SOURCE, {"techniques": techniques, "unmapped": unmapped}, note=note)
