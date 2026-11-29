# PSIRT Triage

Product security triage for a hardware vendor. Reads CycloneDX SBOMs for four product
releases, matches components against known vulnerabilities, decides whether each product is
actually affected, and publishes the answer as a **CycloneDX VEX document** and a
**CSAF 2.0 advisory**.

**27 raw component matches. 18 need customer action. 9 were ruled out with a published
justification — a third of the queue closed without a single patch.**

| | Count |
| --- | --- |
| Raw matches (what a scanner reports) | 27 |
| Affected — remediation required | 18 |
| Not affected — VEX justification published | 9 |
| P1 (emergency advisory) | 4 |
| KEV-listed among affected | 8 |

## The problem this is about

A scanner stops at the match: *this product contains a component with a known CVE.* That is
where the noise comes from. A product CERT has to answer a harder question — **is this
product actually affected?** — and then publish that answer in a form customers' tools can
consume, so every customer doesn't re-investigate what the vendor already analysed.

That second half is what VEX exists for, and it is the half most SBOM tooling skips.

Four properties decide it, and they are recorded per component in the SBOM:

| Property | Question it answers |
| --- | --- |
| `shipped` | Is the component in the delivered artifact at all? |
| `runtime` | Is it loaded at run time, or build-only? |
| `reachable` | Does product code call the affected area? |
| `feature_enabled` | Is the vulnerable code path on in the default configuration? |

Checked in that order — cheapest question first, same order an analyst works in.

## What the triage actually catches

**Log4Shell on two products, two different answers.** `EG-4100` ships log4j 2.14.1 and so
does the scanner's match list. But JNDI lookups were removed from the shipped `log4j2.xml`
in release 3.0, so the product is **not affected** —
`protected_by_mitigating_control`. `EG-4100-LTS` ships 2.11.1 with lookups available, is
externally exposed, and lands at **P1**. Same CVE, same component family, opposite outcomes.

**Component count is not exposure.** `EG-4100` carries the most matches of any product (12)
and has zero P1s. `EG-4100-LTS` has fewer matches (10) and every one of them lands, three at
P1. A dashboard that ranks products by component count would point at exactly the wrong one.

**Version ranges, not just `fixed_in`.** CVE-2022-3602 affects OpenSSL 3.0.x only, and is
fixed in 3.0.7. Matching on `fixed_in` alone flags OpenSSL 1.1.1m too, because `1.1.1m`
sorts below `3.0.7`. Every entry carries `introduced_in` as well, and matching is a half-open
range. This single omission is one of the most common sources of false positives in
SBOM tooling.

**Letter versions sort correctly.** OpenSSL ships `1.1.1n`; letters are part of the
ordering. The comparator splits versions into numeric and alphabetic runs so
`1.1.1m < 1.1.1n < 3.0.7` holds.

## Priority is not severity

CVSS is where ranking starts, not where it ends:

```
score  = CVSS base
       + 3.0  if listed in CISA KEV
       + 2.0  if EPSS >= 0.50   (+0.5 if >= 0.10)
       + 1.5  if the product is externally exposed
       - 3.0  if exploitation requires local access
```

`P1 >= 14 · P2 >= 10 · P3 >= 7 · P4 below`

The effect: CVE-2022-37434 in zlib has a 9.8 base score and ranks below CVE-2022-0778 in
OpenSSL at 7.5, because the OpenSSL flaw is on CISA's exploited list and the zlib one is not.
Dirty Pipe (CVE-2022-0847) is real and KEV-listed but needs local access, so it sits in the
middle of the queue rather than the top.

## The two output formats

**`results/vex.cdx.json`** — CycloneDX 1.5 VEX, one statement per match including the ruled-out
ones. The ruled-out statements are the valuable half.

**`results/egs-2026-0001.csaf.json`** — CSAF 2.0, the structured successor to a PDF bulletin
and the format vendors publish through a CSAF provider. Products ruled out appear under
`known_not_affected` with a `flags` entry giving the reason.

The two specs use **different controlled vocabularies** for the same idea, so the code maps
between them rather than emitting one into the other:

| CycloneDX justification | CSAF flag label |
| --- | --- |
| `code_not_present` | `vulnerable_code_not_present` |
| `code_not_reachable` | `vulnerable_code_not_in_execute_path` |
| `protected_by_mitigating_control` | `inline_mitigations_already_exist` |
| `requires_configuration` | `vulnerable_code_cannot_be_controlled_by_adversary` |
| `requires_environment` | `vulnerable_code_cannot_be_controlled_by_adversary` |

## The product line

Fictional vendor, four maintained releases, 31 components.

| Product | Version | Exposure | Raw | Affected | P1 |
| --- | --- | --- | --- | --- | --- |
| EG-4100 — Industrial Gateway | 3.2.1 | external | 12 | 5 | 0 |
| EG-4100-LTS — Industrial Gateway (LTS) | 2.8.7 | external | 10 | 10 | 3 |
| EG-2200 — Compact Gateway | 1.9.4 | internal | 3 | 1 | 0 |
| EGM-CLOUD — Fleet Manager | 5.1.0 | external | 2 | 2 | 1 |

## Run it

```bash
python src/run.py     # writes data/sboms/, results/, dashboard/data.js
```

No third-party packages. Python 3.9+.

Open `dashboard/index.html` for the interactive view.

## Repo layout

```
src/catalog.py    products, component inventory, bundled vulnerability snapshot
src/sbom.py       CycloneDX 1.5 SBOM emitter + version range comparison
src/triage.py     matching, VEX state decision, exploitability priority
src/publish.py    CycloneDX VEX and CSAF 2.0 advisory output
src/run.py        end-to-end pipeline
data/sboms/       generated CycloneDX SBOMs, one per product
results/          triage.json, vex.cdx.json, egs-2026-0001.csaf.json
dashboard/        index.html, data.js
```

## Limitations

- **The vulnerability data is a bundled static snapshot, not a live feed.** CVE identifiers,
  affected components and CVSS base scores follow each vulnerability's public
  characterisation; EPSS values are illustrative rather than current. Production use means
  pulling from OSV, the NVD API and the CISA KEV catalogue on a schedule.
- **The four reachability properties are authored, not measured.** In a real PSIRT they come
  from an analyst reading the code, or from call-graph analysis. Treating them as SBOM
  metadata is the right shape; deriving them automatically is a much harder problem.
- **The products are fictional** and so is the component inventory. The CVEs are real.
- **Priority weights are a judgement call.** The KEV and exposure adjustments reflect how
  most teams triage, but the specific numbers are mine and would be tuned against a real
  remediation SLA.
- The CSAF output is structurally valid but has not been run through an official CSAF
  validator.

---

Built by Mujtaba Ali — Cybersecurity Analytics & Operations, Penn State.
