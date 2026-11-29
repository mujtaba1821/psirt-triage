"""
Match SBOM components to the vulnerability snapshot, then triage each match.

A scanner stops at the match: "this product contains a component with a known
CVE." That is where the noise comes from. A product CERT has to answer a harder
question — is this product actually affected? — and publish that answer in a
form customers' tools can consume.

This module produces that answer, with a VEX justification for every CVE it
rules out, and a priority for every one it does not.
"""

import json
from pathlib import Path

from catalog import PRODUCTS, VULNS_BY_COMPONENT
from sbom import SBOM_DIR, in_affected_range

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"

# CycloneDX / CSAF VEX analysis states
AFFECTED = "affected"
NOT_AFFECTED = "not_affected"
UNDER_INVESTIGATION = "under_investigation"

# VEX justifications, as defined for not_affected in CycloneDX 1.5
J_NOT_PRESENT = "code_not_present"
J_NOT_REACHABLE = "code_not_reachable"
J_CONFIG_PROTECTS = "protected_by_mitigating_control"
J_CANNOT_CONTROL = "requires_configuration"
J_REQUIRES_ENV = "requires_environment"


def load_sboms():
    boms = {}
    for p in PRODUCTS:
        path = SBOM_DIR / f"{p['product_id']}.cdx.json"
        boms[p["product_id"]] = json.loads(path.read_text())
    return boms


def _props(component):
    return {p["name"].split(":")[-1]: p["value"] for p in component.get("properties", [])}


def match(boms):
    """Every (product, component, CVE) where the installed version is affected.

    This is the scanner's output: the raw queue, before any analysis.
    """
    rows = []
    for product in PRODUCTS:
        bom = boms[product["product_id"]]
        for comp in bom["components"]:
            for v in VULNS_BY_COMPONENT.get(comp["name"], []):
                if in_affected_range(comp["version"], v["introduced_in"], v["fixed_in"]):
                    rows.append({
                        "product_id": product["product_id"],
                        "product": product["name"],
                        "product_version": product["version"],
                        "exposure": product["network_exposure"],
                        "deployment": product["deployment"],
                        "component": comp["name"],
                        "installed": comp["version"],
                        "purl": comp["purl"],
                        "fixed_in": v["fixed_in"],
                        "cve": v["cve"],
                        "alias": v["alias"],
                        "cvss": v["cvss"],
                        "severity": v["severity"],
                        "kev": v["kev"],
                        "epss": v["epss"],
                        "cwe": v["cwe"],
                        "summary": v["summary"],
                        "requires": v["requires"],
                        "flags": _props(comp),
                        "note": _props(comp).get("note", ""),
                    })
    return rows


def triage_one(row):
    """Decide the VEX state for one match, and say why.

    The order matters. Each check answers a cheaper question than the one after
    it, and the first that resolves the case wins — the same order an analyst
    works in: is it even in the build, is it loaded, do we call it, is the
    vulnerable feature on, can the attacker reach it.
    """
    f = row["flags"]
    shipped = f.get("shipped") == "true"
    runtime = f.get("runtime") == "true"
    reachable = f.get("reachable") == "true"
    feature_on = f.get("feature_enabled") == "true"
    needs = set(row["requires"])

    if not shipped:
        return NOT_AFFECTED, J_NOT_PRESENT, "Component is not present in the delivered artifact."

    if not runtime:
        return (NOT_AFFECTED, J_NOT_REACHABLE,
                "Build-time dependency only; not loaded by the shipped runtime.")

    if "reachable" in needs and not reachable:
        return (NOT_AFFECTED, J_NOT_REACHABLE,
                row["note"] or "Product code does not call the affected component path.")

    if "feature_on" in needs and not feature_on:
        return (NOT_AFFECTED, J_CONFIG_PROTECTS,
                row["note"] or "The affected code path is disabled in the shipped configuration.")

    if "external" in needs and row["exposure"] != "external":
        return (NOT_AFFECTED, J_REQUIRES_ENV,
                "Exploitation requires untrusted input from outside the control network; "
                "this product is not externally exposed.")

    if "local_access" in needs:
        return (AFFECTED, None,
                "Requires authenticated local access. Real but lower priority than a "
                "remotely reachable issue.")

    return AFFECTED, None, "Vulnerable component is shipped, loaded and reachable in the default configuration."


def priority(row, state):
    """Rank the affected set. Severity alone is not a priority.

    A critical CVE in a component nothing can reach outranks nothing. A high CVE
    that is externally reachable and on CISA's exploited list outranks a 9.8
    that is not.
    """
    if state != AFFECTED:
        return 0.0, "n/a"

    score = row["cvss"]
    reasons = [f"CVSS {row['cvss']}"]

    if row["kev"]:
        score += 3.0
        reasons.append("CISA KEV")
    if row["epss"] >= 0.5:
        score += 2.0
        reasons.append(f"EPSS {row['epss']:.2f}")
    elif row["epss"] >= 0.1:
        score += 0.5
        reasons.append(f"EPSS {row['epss']:.2f}")
    if row["exposure"] == "external":
        score += 1.5
        reasons.append("externally exposed")
    if "local_access" in row["requires"]:
        score -= 3.0
        reasons.append("local access required")

    return round(min(score, 20.0), 1), ", ".join(reasons)


def band(score):
    """P1 ships an emergency advisory. P4 waits for the next scheduled release."""
    if score >= 14:
        return "P1"
    if score >= 10:
        return "P2"
    if score >= 7:
        return "P3"
    return "P4"


def run():
    boms = load_sboms()
    raw = match(boms)

    out = []
    for row in raw:
        state, justification, rationale = triage_one(row)
        score, why = priority(row, state)
        r = dict(row)
        r.update({
            "state": state,
            "justification": justification,
            "rationale": rationale,
            "priority_score": score,
            "priority": band(score) if state == AFFECTED else None,
            "priority_reason": why,
        })
        out.append(r)

    out.sort(key=lambda r: (-r["priority_score"], r["cve"]))
    return out


if __name__ == "__main__":
    rows = run()
    aff = [r for r in rows if r["state"] == AFFECTED]
    print(f"{len(rows)} raw matches -> {len(aff)} affected")
