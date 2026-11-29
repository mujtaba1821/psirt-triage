"""
Emit a CycloneDX 1.5 SBOM per product.

Real SBOMs come out of the build system. This writes them from the component
inventory so the rest of the pipeline consumes the same format it would in
production — the triage engine reads SBOM files, not Python objects.
"""

import json
import re
from pathlib import Path

from catalog import PRODUCTS, COMPONENTS

DATA = Path(__file__).resolve().parent.parent / "data"
SBOM_DIR = DATA / "sboms"


def _ref(product_id, comp):
    return f"{product_id}:{comp['name']}@{comp['version']}"


def build_sbom(product):
    pid = product["product_id"]
    comps = COMPONENTS[pid]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "serialNumber": f"urn:uuid:00000000-0000-4000-8000-{abs(hash(pid)) % 10**12:012d}",
        "metadata": {
            "timestamp": product["release_date"] + "T00:00:00Z",
            "component": {
                "type": "device" if product["deployment"] == "field" else "application",
                "bom-ref": pid,
                "name": product["name"],
                "version": product["version"],
            },
            "properties": [
                {"name": "edgegate:network_exposure", "value": product["network_exposure"]},
                {"name": "edgegate:deployment", "value": product["deployment"]},
                {"name": "edgegate:support_status", "value": product["status"]},
            ],
        },
        "components": [
            {
                "type": "library",
                "bom-ref": _ref(pid, c),
                "name": c["name"],
                "version": c["version"],
                "purl": c["purl"],
                "scope": "required" if c["runtime"] else "excluded",
                "properties": [
                    {"name": "edgegate:shipped", "value": str(c["shipped"]).lower()},
                    {"name": "edgegate:runtime", "value": str(c["runtime"]).lower()},
                    {"name": "edgegate:reachable", "value": str(c["reachable"]).lower()},
                    {"name": "edgegate:feature_enabled", "value": str(c["feature_on"]).lower()},
                ] + ([{"name": "edgegate:note", "value": c["note"]}] if c["note"] else []),
            }
            for c in comps
        ],
    }


# ---------------------------------------------------------------------------
# Version comparison.
#
# Package versions are not all semver. OpenSSL ships 1.1.1n; letters are part of
# the ordering. This splits a version into comparable numeric and alphabetic
# runs, which handles 1.1.1n < 1.1.1o < 3.0.7 and 2.14.1 < 2.15.0 correctly.
# ---------------------------------------------------------------------------
_PART = re.compile(r"(\d+|[a-zA-Z]+)")


def version_key(v):
    out = []
    for p in _PART.findall(v):
        out.append((0, int(p)) if p.isdigit() else (1, p))
    return out


def is_vulnerable(installed, fixed_in):
    """True when the installed version is older than the first fixed version."""
    return version_key(installed) < version_key(fixed_in)


def in_affected_range(installed, introduced_in, fixed_in):
    """True when installed is inside [introduced_in, fixed_in).

    Matching on fixed_in alone is the classic false-positive generator: OpenSSL
    1.1.1m sorts below 3.0.7, so a 3.0.x-only bug would be reported against the
    1.1.1 branch, which was never affected. The lower bound is not optional.
    """
    v = version_key(installed)
    return version_key(introduced_in) <= v < version_key(fixed_in)


def main():
    SBOM_DIR.mkdir(parents=True, exist_ok=True)
    written = []
    for p in PRODUCTS:
        bom = build_sbom(p)
        path = SBOM_DIR / f"{p['product_id']}.cdx.json"
        path.write_text(json.dumps(bom, indent=2))
        written.append((p["product_id"], len(bom["components"])))
    print(f"Wrote {len(written)} CycloneDX SBOMs to data/sboms/")
    for pid, n in written:
        print(f"  {pid:<14} {n:>3} components")
    return written


if __name__ == "__main__":
    main()
