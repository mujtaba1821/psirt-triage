"""
Emit the machine-readable artifacts a product CERT publishes.

Two formats, two audiences:

- **CycloneDX VEX** answers "does this CVE affect this product?" for every
  match, including the ones ruled out. The ruled-out statements are the
  valuable half: without them, a customer scanning the SBOM re-derives the same
  false positives the vendor already investigated.

- **CSAF 2.0** is the advisory itself — the structured successor to a PDF
  security bulletin, and the format vendors publish through a CSAF provider.
  One advisory per affected product line.
"""

import json
from collections import defaultdict
from datetime import date
from pathlib import Path

from catalog import PRODUCTS
from triage import AFFECTED, NOT_AFFECTED

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"

TODAY = date(2026, 11, 28)
VENDOR = "EdgeGate Systems"
NAMESPACE = "https://psirt.example.invalid"

PRODUCT_BY_ID = {p["product_id"]: p for p in PRODUCTS}

# CycloneDX and CSAF both encode "why this product is not affected", but from
# different controlled vocabularies. Emitting a CycloneDX justification string
# inside a CSAF flag is invalid, so the two are mapped explicitly.
CDX_TO_CSAF_FLAG = {
    "code_not_present": "vulnerable_code_not_present",
    "code_not_reachable": "vulnerable_code_not_in_execute_path",
    "protected_by_mitigating_control": "inline_mitigations_already_exist",
    "requires_configuration": "vulnerable_code_cannot_be_controlled_by_adversary",
    "requires_environment": "vulnerable_code_cannot_be_controlled_by_adversary",
}


# ---------------------------------------------------------------------------
# CycloneDX VEX
# ---------------------------------------------------------------------------
def build_vex(rows):
    vulns = []
    for r in rows:
        analysis = {"state": r["state"], "detail": r["rationale"]}
        if r["justification"]:
            analysis["justification"] = r["justification"]
        if r["state"] == AFFECTED:
            analysis["response"] = ["update"]

        vulns.append({
            "bom-ref": f"{r['product_id']}/{r['cve']}",
            "id": r["cve"],
            "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{r['cve']}"},
            "ratings": [{
                "source": {"name": "NVD"},
                "score": r["cvss"],
                "severity": r["severity"].lower(),
                "method": "CVSSv31",
            }],
            "cwes": [int(r["cwe"].split("-")[1])],
            "description": r["summary"],
            "analysis": analysis,
            "affects": [{"ref": f"{r['product_id']}:{r['component']}@{r['installed']}"}],
            "properties": [
                {"name": "vex:priority", "value": r["priority"] or "n/a"},
                {"name": "vex:priority_score", "value": str(r["priority_score"])},
                {"name": "vex:kev", "value": str(r["kev"]).lower()},
            ],
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": TODAY.isoformat() + "T00:00:00Z",
            "component": {"type": "application", "name": f"{VENDOR} product line", "version": "all"},
            "supplier": {"name": VENDOR},
        },
        "vulnerabilities": vulns,
    }


# ---------------------------------------------------------------------------
# CSAF 2.0
# ---------------------------------------------------------------------------
def _csaf_product_tree(product_ids):
    return {
        "branches": [{
            "category": "vendor",
            "name": VENDOR,
            "branches": [
                {
                    "category": "product_name",
                    "name": PRODUCT_BY_ID[pid]["name"],
                    "branches": [{
                        "category": "product_version",
                        "name": PRODUCT_BY_ID[pid]["version"],
                        "product": {
                            "name": f"{PRODUCT_BY_ID[pid]['name']} {PRODUCT_BY_ID[pid]['version']}",
                            "product_id": pid,
                        },
                    }],
                }
                for pid in sorted(product_ids)
            ],
        }]
    }


def build_csaf(rows, advisory_id):
    """One advisory covering every CVE currently requiring customer action."""
    actionable = [r for r in rows if r["state"] == AFFECTED]
    ruled_out = [r for r in rows if r["state"] == NOT_AFFECTED]

    by_cve = defaultdict(lambda: {"affected": [], "not_affected": []})
    for r in actionable:
        by_cve[r["cve"]]["affected"].append(r)
    for r in ruled_out:
        by_cve[r["cve"]]["not_affected"].append(r)

    all_products = {r["product_id"] for r in rows}

    vulnerabilities = []
    for cve in sorted(by_cve, key=lambda c: -max(
            (x["priority_score"] for x in by_cve[c]["affected"]), default=0)):
        group = by_cve[cve]
        sample = (group["affected"] or group["not_affected"])[0]

        status = {}
        if group["affected"]:
            status["known_affected"] = sorted({r["product_id"] for r in group["affected"]})
        if group["not_affected"]:
            status["known_not_affected"] = sorted({r["product_id"] for r in group["not_affected"]})

        entry = {
            "cve": cve,
            "cwe": {"id": sample["cwe"], "name": sample["cwe"]},
            "notes": [
                {"category": "description", "title": "Summary", "text": sample["summary"]},
            ],
            "product_status": status,
            "scores": [{
                "cvss_v3": {"version": "3.1", "baseScore": sample["cvss"],
                            "baseSeverity": sample["severity"].upper()},
                "products": sorted({r["product_id"] for r in group["affected"]}) or
                            sorted({r["product_id"] for r in group["not_affected"]}),
            }],
        }

        if group["affected"]:
            fixed = sorted({r["fixed_in"] for r in group["affected"]})
            comp = sample["component"]
            entry["remediations"] = [{
                "category": "vendor_fix",
                "details": f"Update {comp} to {', '.join(fixed)} or later. "
                           f"Fixed firmware is available from the EdgeGate support portal.",
                "product_ids": sorted({r["product_id"] for r in group["affected"]}),
            }]
            entry["threats"] = [{
                "category": "exploit_status",
                "details": "Listed in the CISA Known Exploited Vulnerabilities catalogue."
                           if sample["kev"] else "No confirmed in-the-wild exploitation.",
                "product_ids": sorted({r["product_id"] for r in group["affected"]}),
            }]

        # The flags carry the vendor's reasoning for every product ruled out.
        if group["not_affected"]:
            flags = defaultdict(list)
            for r in group["not_affected"]:
                label = CDX_TO_CSAF_FLAG.get(r["justification"], "vulnerable_code_not_present")
                flags[label].append(r["product_id"])
            entry["flags"] = [
                {"label": j, "product_ids": sorted(pids)} for j, pids in sorted(flags.items())
            ]

        vulnerabilities.append(entry)

    return {
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.0",
            "title": f"{VENDOR} EdgeGate product line — third-party component advisory",
            "tracking": {
                "id": advisory_id,
                "status": "final",
                "version": "1",
                "initial_release_date": TODAY.isoformat() + "T00:00:00Z",
                "current_release_date": TODAY.isoformat() + "T00:00:00Z",
                "generator": {"engine": {"name": "psirt-triage", "version": "1.0"}},
                "revision_history": [{
                    "number": "1", "date": TODAY.isoformat() + "T00:00:00Z",
                    "summary": "Initial release.",
                }],
            },
            "publisher": {
                "category": "vendor",
                "name": f"{VENDOR} ProductCERT",
                "namespace": NAMESPACE,
            },
            "notes": [{
                "category": "general",
                "title": "Scope",
                "text": "Every component match across the EdgeGate product line was "
                        "individually assessed. Products listed as not affected were "
                        "analysed and ruled out; the reason is recorded as a flag on each "
                        "vulnerability so downstream scanners do not re-raise them.",
            }],
            "distribution": {"text": "Illustrative advisory generated from synthetic product data."},
        },
        "product_tree": _csaf_product_tree(all_products),
        "vulnerabilities": vulnerabilities,
    }


def write_all(rows):
    RESULTS.mkdir(exist_ok=True)
    advisory_id = f"EGS-{TODAY.year}-0001"

    vex = build_vex(rows)
    csaf = build_csaf(rows, advisory_id)

    (RESULTS / "vex.cdx.json").write_text(json.dumps(vex, indent=2))
    (RESULTS / f"{advisory_id.lower()}.csaf.json").write_text(json.dumps(csaf, indent=2))
    return advisory_id, vex, csaf
