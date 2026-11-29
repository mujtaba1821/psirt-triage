"""End-to-end pipeline: SBOMs -> matches -> triage -> VEX + CSAF -> dashboard."""

import json
from collections import Counter, defaultdict
from pathlib import Path

import sbom
import publish
from catalog import PRODUCTS
from triage import run as run_triage, AFFECTED, NOT_AFFECTED

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
DASH = ROOT / "dashboard"


def summarise(rows, advisory_id):
    affected = [r for r in rows if r["state"] == AFFECTED]
    ruled_out = [r for r in rows if r["state"] == NOT_AFFECTED]

    by_product = defaultdict(lambda: {"raw": 0, "affected": 0, "p1": 0})
    for r in rows:
        b = by_product[r["product_id"]]
        b["raw"] += 1
        if r["state"] == AFFECTED:
            b["affected"] += 1
            if r["priority"] == "P1":
                b["p1"] += 1

    return {
        "vendor": publish.VENDOR,
        "as_of": publish.TODAY.isoformat(),
        "advisory_id": advisory_id,
        "products": len(PRODUCTS),
        "components": sum(len(c) for c in __import__("catalog").COMPONENTS.values()),
        "raw_matches": len(rows),
        "affected": len(affected),
        "not_affected": len(ruled_out),
        "noise_removed_pct": round(len(ruled_out) / len(rows) * 100, 1) if rows else 0,
        "priorities": dict(Counter(r["priority"] for r in affected)),
        "justifications": dict(Counter(r["justification"] for r in ruled_out)),
        "kev_affected": sum(1 for r in affected if r["kev"]),
        "by_product": {k: dict(v) for k, v in by_product.items()},
        "product_meta": {p["product_id"]: p for p in PRODUCTS},
    }


def main():
    sbom.main()
    print()

    rows = run_triage()
    advisory_id, vex, csaf = publish.write_all(rows)
    summary = summarise(rows, advisory_id)

    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "triage.json").write_text(
        json.dumps({"summary": summary, "findings": rows}, indent=2))

    DASH.mkdir(exist_ok=True)
    (DASH / "data.js").write_text(
        "window.TRIAGE = " + json.dumps({"summary": summary, "findings": rows}) + ";\n")

    # ------------------------------------------------------------------
    print(f"{summary['vendor']} ProductCERT — triage as of {summary['as_of']}\n")
    print(f"{summary['raw_matches']} raw component matches across "
          f"{summary['products']} products / {summary['components']} components")
    print(f"  -> {summary['affected']} affected, {summary['not_affected']} ruled out "
          f"({summary['noise_removed_pct']}% of the queue closed with a VEX justification)\n")

    print(f"{'Product':<13} {'Exposure':<9} {'Raw':>5} {'Affected':>9} {'P1':>4}")
    print("-" * 46)
    for p in PRODUCTS:
        b = summary["by_product"].get(p["product_id"], {"raw": 0, "affected": 0, "p1": 0})
        print(f"{p['product_id']:<13} {p['network_exposure']:<9} "
              f"{b['raw']:>5} {b['affected']:>9} {b['p1']:>4}")
    print("-" * 46)

    print(f"\nPriority: " + ", ".join(
        f"{k} {v}" for k, v in sorted(summary['priorities'].items())))
    print("Ruled out: " + ", ".join(
        f"{k} {v}" for k, v in sorted(summary['justifications'].items())))
    print(f"KEV-listed among affected: {summary['kev_affected']}")

    print(f"\nTop of the remediation queue:")
    for r in [x for x in rows if x["state"] == AFFECTED][:5]:
        name = f"{r['cve']}" + (f" ({r['alias']})" if r["alias"] else "")
        print(f"  {r['priority']} {r['priority_score']:>5}  {name:<28} "
              f"{r['product_id']:<12} {r['component']} — {r['priority_reason']}")

    print(f"\nWrote results/triage.json, results/vex.cdx.json, "
          f"results/{advisory_id.lower()}.csaf.json")
    print("Open dashboard/index.html")


if __name__ == "__main__":
    main()
