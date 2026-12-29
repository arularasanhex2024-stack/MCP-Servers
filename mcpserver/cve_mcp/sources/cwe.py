"""CWE: the MITRE CWE REST API plus a built-in table of the 41 weaknesses seen most often."""

from typing import Any

from .. import validation as v
from ..http import SourceError, http
from ..models import not_found, success
from ..shaping import clip
from ..tooling import tool

API_SOURCE = "mitre-cwe-api"
STATIC_SOURCE = "cwe-static"
API = "https://cwe-api.mitre.org/api/v1"
PRIMARY_VIEW = "1000"  # "Research Concepts": the view whose parent/child links define the hierarchy

# (id, name, description, category): copied from MITRE's CWE definitions in shortened form.
_STATIC: list[tuple[int, str, str, str]] = [
    (20, "Improper Input Validation", "The product receives input but does not validate or incorrectly validates that the input has the properties required to process the data safely.", "Input Validation"),
    (22, "Path Traversal", "The product uses external input to construct a pathname intended to identify a file or directory below a restricted parent, but does not properly neutralize special elements that can cause resolution outside the restricted directory.", "Input Validation"),
    (77, "Command Injection", "The product constructs all or part of a command using externally-influenced input but does not neutralize or incorrectly neutralizes special elements that could modify the intended command.", "Injection"),
    (78, "OS Command Injection", "The product constructs all or part of an OS command using externally-influenced input but does not neutralize or incorrectly neutralizes special elements that could modify the intended OS command.", "Injection"),
    (79, "Cross-site Scripting (XSS)", "The product does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output used as a web page served to other users.", "Injection"),
    (89, "SQL Injection", "The product constructs all or part of an SQL command using externally-influenced input but does not neutralize or incorrectly neutralizes special elements that could modify the intended SQL command.", "Injection"),
    (94, "Code Injection", "The product constructs all or part of a code segment using externally-influenced input but does not neutralize or incorrectly neutralizes special elements that could modify the intended code segment.", "Injection"),
    (119, "Buffer Overflow", "The product performs operations on a memory buffer but can read from or write to a memory location outside the intended boundary of the buffer.", "Memory Safety"),
    (120, "Classic Buffer Overflow", "The program copies an input buffer to an output buffer without verifying that the size of the input buffer is less than the size of the output buffer.", "Memory Safety"),
    (125, "Out-of-bounds Read", "The product reads data past the end, or before the beginning, of the intended buffer.", "Memory Safety"),
    (190, "Integer Overflow", "The product performs a calculation that can produce an integer overflow or wraparound when the logic assumes the resulting value will always be larger than the original.", "Memory Safety"),
    (200, "Information Exposure", "The product exposes sensitive information to an actor that is not explicitly authorized to have access to that information.", "Information Disclosure"),
    (269, "Improper Privilege Management", "The product does not properly assign, modify, track, or check privileges for an actor, creating an unintended sphere of control.", "Access Control"),
    (276, "Incorrect Default Permissions", "During installation, installed file permissions are set to allow anyone to modify those files.", "Access Control"),
    (287, "Improper Authentication", "When an actor claims to have a given identity, the product does not prove or insufficiently proves that the claim is correct.", "Authentication"),
    (306, "Missing Authentication", "The product does not perform any authentication for functionality that requires a provable user identity or consumes a significant amount of resources.", "Authentication"),
    (312, "Cleartext Storage of Sensitive Information", "The product stores sensitive information in cleartext within a resource that might be accessible to another control sphere.", "Cryptography"),
    (327, "Use of Broken Crypto Algorithm", "The product uses a broken or risky cryptographic algorithm or protocol.", "Cryptography"),
    (352, "Cross-Site Request Forgery (CSRF)", "The web application does not sufficiently verify whether a well-formed, valid, consistent request was intentionally provided by the user who submitted the request.", "Session Management"),
    (362, "Race Condition", "The product contains a code sequence that can run concurrently with other code, and the code sequence requires temporary exclusive access to a shared resource.", "Concurrency"),
    (400, "Uncontrolled Resource Consumption", "The product does not properly control the allocation and maintenance of a limited resource, thereby enabling an actor to influence the amount of resources consumed.", "Resource Management"),
    (416, "Use After Free", "Referencing memory after it has been freed can cause a program to crash, use unexpected values, or execute code.", "Memory Safety"),
    (434, "Unrestricted Upload of Dangerous File", "The product allows the upload of files with dangerous types that can be automatically processed within the product's environment.", "Input Validation"),
    (476, "NULL Pointer Dereference", "A NULL pointer dereference occurs when the application dereferences a pointer that it expects to be valid, but is NULL.", "Memory Safety"),
    (502, "Deserialization of Untrusted Data", "The product deserializes untrusted data without sufficiently verifying that the resulting data will be valid.", "Input Validation"),
    (522, "Insufficiently Protected Credentials", "The product transmits or stores authentication credentials, but uses an insecure method susceptible to unauthorized interception and/or retrieval.", "Cryptography"),
    (601, "Open Redirect", "A web application accepts a user-controlled input that specifies a link to an external site, and uses that link in a redirect.", "Input Validation"),
    (611, "XML External Entity (XXE)", "The product processes an XML document that can contain XML entities with URIs that resolve to documents outside of the intended sphere of control.", "Injection"),
    (613, "Insufficient Session Expiration", "The product does not sufficiently expire an old session ID after a new session ID has been assigned or the old session has ended.", "Session Management"),
    (639, "Insecure Direct Object Reference (IDOR)", "The system's authorization functionality does not prevent one user from gaining access to another user's data or record by modifying the key value identifying the data.", "Access Control"),
    (732, "Incorrect Permission Assignment", "The product specifies permissions for a security-critical resource in a way that allows that resource to be read or modified by unintended actors.", "Access Control"),
    (754, "Improper Check for Unusual Conditions", "The product does not check or incorrectly checks for unusual or exceptional conditions that are not expected to occur frequently.", "Error Handling"),
    (787, "Out-of-bounds Write", "The product writes data past the end, or before the beginning, of the intended buffer.", "Memory Safety"),
    (798, "Use of Hard-coded Credentials", "The product contains hard-coded credentials, such as a password or cryptographic key, which it uses for its own inbound authentication or outbound communication.", "Authentication"),
    (862, "Missing Authorization", "The product does not perform an authorization check when an actor attempts to access a resource or perform an action.", "Access Control"),
    (863, "Incorrect Authorization", "The product performs an authorization check when an actor attempts to access a resource or perform an action, but it does not correctly perform the check.", "Access Control"),
    (913, "Improper Control of Dynamically-Managed Code Resources", "The product does not properly restrict reading from or writing to dynamically-managed code resources such as variables, objects, classes, attributes, functions, or executable instructions or statements.", "Code Quality"),
    (918, "Server-Side Request Forgery (SSRF)", "The web server receives a URL or similar request from an upstream component and retrieves the contents of this URL, but does not sufficiently ensure that the request is being sent to the expected destination.", "Injection"),
    (1021, "Improper Restriction of Rendered UI Layers (Clickjacking)", "The web application does not restrict or incorrectly restricts frame objects or UI layers that belong to another application or domain.", "UI Security"),
    (1321, "Prototype Pollution", "The product receives input from an upstream component that specifies attributes that are to be initialized or updated in an object, but it does not properly control modifications of attributes of the object prototype.", "Injection"),
]
STATIC: dict[int, dict[str, Any]] = {
    n: {"id": f"CWE-{n}", "name": name, "description": desc, "category": cat} for n, name, desc, cat in _STATIC
}

# MITRE's published "CWE Top 25 Most Dangerous Software Weaknesses", in rank order.
TOP25: dict[int, list[int]] = {
    2023: [787, 79, 89, 416, 78, 20, 125, 22, 352, 434, 862, 476, 287, 190, 502, 77, 119, 798, 918, 306, 362, 269, 94, 863, 276],
    2024: [79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77, 287, 269, 502, 200, 863, 918, 119, 476, 798, 190, 400, 306],
}


def _listify(value: Any) -> list[Any]:
    return value if isinstance(value, list) else ([] if value is None else [value])


def _weakness(raw: dict[str, Any]) -> dict[str, Any]:
    related = []
    for r in _listify(raw.get("RelatedWeaknesses")):
        if str(r.get("ViewID")) == PRIMARY_VIEW and r.get("CweID"):
            related.append({"nature": r.get("Nature"), "cwe_id": f"CWE-{r['CweID']}"})
    platforms = []
    for p in _listify(raw.get("ApplicablePlatforms")):
        platforms.append({"type": p.get("Type"), "name": p.get("Name") or p.get("Class"), "prevalence": p.get("Prevalence")})
    consequences = [
        {"scope": c.get("Scope"), "impact": c.get("Impact")} for c in _listify(raw.get("CommonConsequences"))[:8]
    ]
    detection = [
        {"method": d.get("Method"), "effectiveness": d.get("Effectiveness")} for d in _listify(raw.get("DetectionMethods"))[:8]
    ]
    mitigations = [
        {"phase": m.get("Phase"), "strategy": m.get("Strategy"), "description": clip((m.get("Description") or "").strip(), 400)}
        for m in _listify(raw.get("PotentialMitigations"))[:8]
    ]
    return {
        "id": f"CWE-{raw.get('ID')}",
        "name": raw.get("Name"),
        "abstraction": raw.get("Abstraction"),
        "status": raw.get("Status"),
        "likelihood_of_exploit": raw.get("LikelihoodOfExploit"),
        "description": raw.get("Description"),
        "extended_description": clip((raw.get("ExtendedDescription") or "").strip() or None, 1500),
        "related_weaknesses": related,
        "applicable_platforms": platforms,
        "common_consequences": consequences,
        "detection_methods": detection,
        "mitigations": mitigations,
    }


@tool
async def cwe_lookup(id: str | None = None, query: str | None = None) -> dict[str, Any]:
    """Offline lookup in the built-in table of 41 common CWEs. Give either `id` (CWE-79 or 79) or a text `query`."""
    if (id is None) == (query is None):
        raise v.ValidationError("Give exactly one of id or query")
    if id is not None:
        n = v.cwe_number(id, "id")
        entry = STATIC.get(n)
        if not entry:
            return not_found(STATIC_SOURCE, f"CWE-{n} is not in the built-in table of {len(STATIC)} common weaknesses; try cwe_get for the full MITRE record.")
        return success(STATIC_SOURCE, entry)
    q = v.text(query, "query").lower()
    hits = [e for e in STATIC.values() if q in f"{e['id']} {e['name']} {e['description']} {e['category']}".lower()]
    if not hits:
        return not_found(STATIC_SOURCE, f"No built-in CWE matches {query!r}.", data={"total": 0})
    return success(STATIC_SOURCE, {"total": len(hits), "results": hits})


@tool
async def cwe_get(id: str) -> dict[str, Any]:
    """Full MITRE record for one weakness: description, related weaknesses, platforms, consequences, detection methods and mitigations."""
    n = v.cwe_number(id, "id")
    try:
        resp = await http.request(API_SOURCE, f"{API}/cwe/weakness/{n}")
    except SourceError as exc:
        if n in STATIC:  # MITRE API down: fall back to the built-in summary, and say so
            return success(STATIC_SOURCE, STATIC[n], note=f"MITRE CWE API unavailable ({exc.kind}); showing the built-in summary only.")
        raise
    weaknesses = (resp.data or {}).get("Weaknesses") if resp.status != 404 else None
    if not weaknesses:
        return not_found(API_SOURCE, f"MITRE has no weakness CWE-{n}. (Categories and views are not supported by this tool.)", from_cache=resp.from_cache)
    return success(API_SOURCE, _weakness(weaknesses[0]), from_cache=resp.from_cache)


@tool
async def cwe_hierarchy(id: str) -> dict[str, Any]:
    """Parent (ChildOf) and child (ParentOf) weaknesses of a CWE in MITRE's Research Concepts view, with names."""
    n = v.cwe_number(id, "id")
    base = await http.request(API_SOURCE, f"{API}/cwe/weakness/{n}")
    weaknesses = (base.data or {}).get("Weaknesses") if base.status != 404 else None
    if not weaknesses:
        return not_found(API_SOURCE, f"MITRE has no weakness CWE-{n}.", from_cache=base.from_cache)
    raw = weaknesses[0]
    parents = sorted({int(r["CweID"]) for r in _listify(raw.get("RelatedWeaknesses"))
                      if r.get("Nature") == "ChildOf" and str(r.get("ViewID")) == PRIMARY_VIEW and r.get("CweID")})
    kids_resp = await http.request(API_SOURCE, f"{API}/cwe/{n}/children")
    children = sorted({int(c["ID"]) for c in (kids_resp.data or []) if str(c.get("ID", "")).isdigit()}) if kids_resp.status != 404 else []
    wanted = (parents + children)[:40]
    names: dict[int, str] = {}
    if wanted:
        try:
            named = await http.request(API_SOURCE, f"{API}/cwe/weakness/{','.join(map(str, wanted))}")
            names = {int(w["ID"]): w.get("Name") for w in (named.data or {}).get("Weaknesses", [])}
        except SourceError:
            pass  # names are a nicety; the IDs are the answer

    def entry(i: int) -> dict[str, Any]:
        return {"id": f"CWE-{i}", "name": names.get(i)}

    data = {
        "cwe": {"id": f"CWE-{n}", "name": raw.get("Name"), "abstraction": raw.get("Abstraction")},
        "parents": [entry(i) for i in parents],
        "children": [entry(i) for i in children],
    }
    return success(API_SOURCE, data, from_cache=base.from_cache and kids_resp.from_cache)


@tool
async def cwe_top25(year: int | None = None) -> dict[str, Any]:
    """MITRE's CWE Top 25 Most Dangerous Software Weaknesses for 2023 or 2024 (default 2024), in rank order. Built in: MITRE's REST API has no Top 25 endpoint."""
    y = 2024 if year is None else year
    if y not in TOP25:
        raise v.ValidationError(f"Only these years are built in: {', '.join(map(str, sorted(TOP25)))}")
    rows = [{"rank": i + 1, **STATIC[n]} for i, n in enumerate(TOP25[y])]
    return success(STATIC_SOURCE, {"year": y, "results": rows})
