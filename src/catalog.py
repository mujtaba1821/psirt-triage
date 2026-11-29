"""
Product catalog, component inventory, and the bundled vulnerability snapshot.

The products are fictional. The components and CVEs are real, well-documented
open-source vulnerabilities — using real ones keeps the triage honest, because
"is this reachable in our product?" only has a meaningful answer for a
vulnerability that actually exists.

The vulnerability data is a STATIC SNAPSHOT authored for this project, not a
live feed. CVSS values follow each CVE's published base score; EPSS values are
illustrative and chosen to be representative rather than current. A production
pipeline would pull from OSV, the NVD API and the CISA KEV catalogue on a
schedule. See `Limitations` in the README.
"""

# ---------------------------------------------------------------------------
# Products: an industrial edge gateway line, four maintained releases
# ---------------------------------------------------------------------------
PRODUCTS = [
    {
        "product_id": "EG-4100",
        "name": "EdgeGate 4100 Industrial Gateway",
        "version": "3.2.1",
        "status": "supported",
        "release_date": "2026-08-14",
        "network_exposure": "external",
        "deployment": "field",
    },
    {
        "product_id": "EG-4100-LTS",
        "name": "EdgeGate 4100 Industrial Gateway (LTS)",
        "version": "2.8.7",
        "status": "supported_lts",
        "release_date": "2025-11-03",
        "network_exposure": "external",
        "deployment": "field",
    },
    {
        "product_id": "EG-2200",
        "name": "EdgeGate 2200 Compact Gateway",
        "version": "1.9.4",
        "status": "supported",
        "release_date": "2026-05-22",
        "network_exposure": "internal",
        "deployment": "field",
    },
    {
        "product_id": "EGM-CLOUD",
        "name": "EdgeGate Fleet Manager",
        "version": "5.1.0",
        "status": "supported",
        "release_date": "2026-09-30",
        "network_exposure": "external",
        "deployment": "cloud",
    },
]

# ---------------------------------------------------------------------------
# Component inventory.
#
# shipped    — present in the delivered artifact
# runtime    — loaded at run time (a build-only dependency is not)
# reachable  — product code actually calls the affected area
# feature_on — the affected code path is enabled in the default configuration
#
# These four fields are what separate a scanner hit from a real advisory. A
# PSIRT analyst gathers them by hand for every match; recording them as product
# metadata is what makes the triage reproducible instead of tribal knowledge.
# ---------------------------------------------------------------------------
def _c(name, version, purl_type, shipped=True, runtime=True, reachable=True,
       feature_on=True, note=""):
    return {
        "name": name, "version": version, "purl": f"pkg:{purl_type}/{name}@{version}",
        "shipped": shipped, "runtime": runtime, "reachable": reachable,
        "feature_on": feature_on, "note": note,
    }


COMPONENTS = {
    # Current mainline. Hardened configuration, newer base — most matches here
    # resolve to not_affected, which is the point.
    "EG-4100": [
        _c("log4j-core", "2.14.1", "maven/org.apache.logging.log4j",
           feature_on=False,
           note="JNDI lookups removed from the shipped log4j2.xml in 3.0; "
                "formatMsgNoLookups enforced at startup"),
        _c("openssl", "3.0.6", "generic"),
        _c("curl", "7.84.0", "generic", feature_on=False,
           note="built with --disable-proxy; the gateway has no SOCKS path"),
        _c("busybox", "1.34.1", "generic", reachable=False,
           note="only the shell and init applets are compiled in; no nslookup/DNS applet"),
        _c("commons-text", "1.9", "maven/org.apache.commons", runtime=False,
           note="used by the build-time report generator, not packaged in the firmware"),
        _c("zlib", "1.2.11", "generic", feature_on=False,
           note="inflateGetHeader is never called; the gateway does not parse gzip headers"),
        _c("expat", "2.4.8", "generic"),
        _c("jackson-databind", "2.13.1", "maven/com.fasterxml.jackson.core"),
        _c("linux-kernel", "5.15.0", "generic"),
        _c("spring-core", "5.3.17", "maven/org.springframework", runtime=False,
           note="pulled in by a Gradle plugin; absent from the firmware image"),
    ],
    # The long-term-support branch. Older everything, fewer mitigations — this
    # is where the real exposure lives.
    "EG-4100-LTS": [
        _c("log4j-core", "2.11.1", "maven/org.apache.logging.log4j",
           note="LTS branch predates the config hardening; JNDI lookups available"),
        _c("openssl", "1.1.1m", "generic"),
        _c("curl", "7.79.1", "generic",
           note="SOCKS5 proxy support is enabled for the remote-support tunnel"),
        _c("busybox", "1.33.1", "generic"),
        _c("commons-text", "1.9", "maven/org.apache.commons",
           note="string interpolation used in the alarm-template engine"),
        _c("zlib", "1.2.11", "generic"),
        _c("expat", "2.4.1", "generic"),
        _c("jackson-databind", "2.12.3", "maven/com.fasterxml.jackson.core"),
        _c("linux-kernel", "5.10.0", "generic"),
    ],
    # Compact model, control-network only. Same code, different blast radius.
    "EG-2200": [
        _c("openssl", "3.0.8", "generic"),
        _c("curl", "7.88.1", "generic", feature_on=False,
           note="built with --disable-proxy"),
        _c("busybox", "1.36.0", "generic"),
        _c("commons-text", "1.9", "maven/org.apache.commons",
           note="alarm-template engine, same as LTS"),
        _c("zlib", "1.2.13", "generic"),
        _c("linux-kernel", "5.15.0", "generic"),
    ],
    # Cloud side. Internet-facing web application.
    "EGM-CLOUD": [
        _c("spring-core", "5.3.17", "maven/org.springframework",
           note="serves HTTP requests through Spring MVC on Tomcat"),
        _c("jackson-databind", "2.13.1", "maven/com.fasterxml.jackson.core"),
        _c("openssl", "3.0.8", "generic"),
        _c("log4j-core", "2.17.1", "maven/org.apache.logging.log4j"),
        _c("commons-text", "1.10.0", "maven/org.apache.commons"),
        _c("zlib", "1.2.13", "generic"),
    ],
}

# ---------------------------------------------------------------------------
# Bundled vulnerability snapshot.
#
# introduced_in — first version in the affected range. Without this, matching on
#                 fixed_in alone flags every older branch: OpenSSL 1.1.1 would
#                 be reported for a 3.0.x-only bug, because 1.1.1 < 3.0.7.
# fixed_in      — first version containing the fix
# kev           — listed in CISA's Known Exploited Vulnerabilities catalogue
# epss          — exploit prediction score 0-1 (illustrative)
# requires      — the condition under which a product is genuinely affected.
#                 This is the field that makes a VEX statement possible.
# ---------------------------------------------------------------------------
VULNS = [
    {
        "cve": "CVE-2021-44228", "alias": "Log4Shell",
        "component": "log4j-core", "introduced_in": "2.0", "fixed_in": "2.15.0",
        "cvss": 10.0, "severity": "Critical", "kev": True, "epss": 0.94,
        "cwe": "CWE-502",
        "summary": "JNDI lookup in message handling allows remote code execution.",
        "requires": ["feature_on"],
    },
    {
        "cve": "CVE-2021-45046", "alias": None,
        "component": "log4j-core", "introduced_in": "2.0", "fixed_in": "2.16.0",
        "cvss": 9.0, "severity": "Critical", "kev": True, "epss": 0.50,
        "cwe": "CWE-917",
        "summary": "Incomplete fix for CVE-2021-44228 in certain non-default configurations.",
        "requires": ["feature_on"],
    },
    {
        "cve": "CVE-2022-22965", "alias": "Spring4Shell",
        "component": "spring-core", "introduced_in": "5.0", "fixed_in": "5.3.18",
        "cvss": 9.8, "severity": "Critical", "kev": True, "epss": 0.94,
        "cwe": "CWE-94",
        "summary": "Data binding on JDK 9+ permits remote code execution in some deployments.",
        "requires": ["reachable"],
    },
    {
        "cve": "CVE-2022-42889", "alias": "Text4Shell",
        "component": "commons-text", "introduced_in": "1.5", "fixed_in": "1.10.0",
        "cvss": 9.8, "severity": "Critical", "kev": True, "epss": 0.90,
        "cwe": "CWE-94",
        "summary": "String interpolation evaluates script, DNS and URL lookups on untrusted input.",
        "requires": ["reachable", "external"],
    },
    {
        "cve": "CVE-2022-0778", "alias": None,
        "component": "openssl", "introduced_in": "1.0.2", "fixed_in": "1.1.1n",
        "cvss": 7.5, "severity": "High", "kev": True, "epss": 0.40,
        "cwe": "CWE-835",
        "summary": "Infinite loop in BN_mod_sqrt reached when parsing a crafted certificate.",
        "requires": ["reachable"],
    },
    {
        "cve": "CVE-2022-3602", "alias": None,
        "component": "openssl", "introduced_in": "3.0.0", "fixed_in": "3.0.7",
        "cvss": 7.5, "severity": "High", "kev": False, "epss": 0.10,
        "cwe": "CWE-787",
        "summary": "Buffer overflow in X.509 email address punycode decoding.",
        "requires": ["reachable"],
    },
    {
        "cve": "CVE-2022-3786", "alias": None,
        "component": "openssl", "introduced_in": "3.0.0", "fixed_in": "3.0.7",
        "cvss": 7.5, "severity": "High", "kev": False, "epss": 0.10,
        "cwe": "CWE-787",
        "summary": "Buffer overflow in X.509 name constraint checking.",
        "requires": ["reachable"],
    },
    {
        "cve": "CVE-2023-38545", "alias": None,
        "component": "curl", "introduced_in": "7.69.0", "fixed_in": "8.4.0",
        "cvss": 8.8, "severity": "High", "kev": False, "epss": 0.20,
        "cwe": "CWE-787",
        "summary": "Heap buffer overflow in the SOCKS5 proxy handshake.",
        "requires": ["feature_on"],
    },
    {
        "cve": "CVE-2022-37434", "alias": None,
        "component": "zlib", "introduced_in": "1.2.4", "fixed_in": "1.2.12",
        "cvss": 9.8, "severity": "Critical", "kev": False, "epss": 0.05,
        "cwe": "CWE-125",
        "summary": "Heap out-of-bounds read in inflateGetHeader when processing gzip headers.",
        "requires": ["feature_on"],
    },
    {
        "cve": "CVE-2022-40674", "alias": None,
        "component": "expat", "introduced_in": "2.0", "fixed_in": "2.4.9",
        "cvss": 8.1, "severity": "High", "kev": False, "epss": 0.05,
        "cwe": "CWE-416",
        "summary": "Use-after-free in the parser when handling malformed XML input.",
        "requires": ["reachable"],
    },
    {
        "cve": "CVE-2022-28391", "alias": None,
        "component": "busybox", "introduced_in": "1.28.0", "fixed_in": "1.35.0",
        "cvss": 9.8, "severity": "Critical", "kev": False, "epss": 0.05,
        "cwe": "CWE-94",
        "summary": "Escape sequence injection through DNS resolver output.",
        "requires": ["reachable"],
    },
    {
        "cve": "CVE-2022-0847", "alias": "Dirty Pipe",
        "component": "linux-kernel", "introduced_in": "5.8", "fixed_in": "5.16.11",
        "cvss": 7.8, "severity": "High", "kev": True, "epss": 0.50,
        "cwe": "CWE-281",
        "summary": "Improper pipe buffer initialisation allows overwriting read-only files.",
        "requires": ["local_access"],
    },
    {
        "cve": "CVE-2020-36518", "alias": None,
        "component": "jackson-databind", "introduced_in": "2.0", "fixed_in": "2.13.2",
        "cvss": 7.5, "severity": "High", "kev": False, "epss": 0.05,
        "cwe": "CWE-787",
        "summary": "Resource exhaustion through deeply nested object deserialization.",
        "requires": ["reachable"],
    },
]

VULNS_BY_COMPONENT = {}
for v in VULNS:
    VULNS_BY_COMPONENT.setdefault(v["component"], []).append(v)
