// Names and links for the weakness ids the store holds: `CWE-79` and OWASP Top
// 10 categories such as `A01:2021`. CWE names come from cwe-names.json, which
// app/scripts/refresh_cwe_names.py builds from MITRE's list; it is loaded on
// first use, so the main bundle does not carry the CWE name table. The OWASP
// names are written out below: three editions of ten, which OWASP does not
// revise.

import { useEffect, useState } from "react";

export interface Weakness {
  id: string;
  name: string | null;
  href: string | null;
}

// Names and pages as top10.owasp.org and OWASP's 2017 site list them,
// 2026-12-06. Each URL was fetched and returned 200. The 2017 site's own link
// to A10 encodes its "&" twice, so this one does too. Semgrep writes 2017's ids
// with two digits (A01:2017) where OWASP writes A1:2017; the keys follow Semgrep.
const OWASP: Record<string, [string, string]> = {
  "A01:2025": ["Broken Access Control", "https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/"],
  "A02:2025": ["Security Misconfiguration", "https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/"],
  "A03:2025": ["Software Supply Chain Failures", "https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/"],
  "A04:2025": ["Cryptographic Failures", "https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/"],
  "A05:2025": ["Injection", "https://top10.owasp.org/2025/A05_2025-Injection/"],
  "A06:2025": ["Insecure Design", "https://top10.owasp.org/2025/A06_2025-Insecure_Design/"],
  "A07:2025": ["Authentication Failures", "https://top10.owasp.org/2025/A07_2025-Authentication_Failures/"],
  "A08:2025": [
    "Software or Data Integrity Failures",
    "https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/",
  ],
  "A09:2025": [
    "Security Logging and Alerting Failures",
    "https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/",
  ],
  "A10:2025": [
    "Mishandling of Exceptional Conditions",
    "https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/",
  ],
  "A01:2021": ["Broken Access Control", "https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/"],
  "A02:2021": ["Cryptographic Failures", "https://top10.owasp.org/2021/A02_2021-Cryptographic_Failures/"],
  "A03:2021": ["Injection", "https://top10.owasp.org/2021/A03_2021-Injection/"],
  "A04:2021": ["Insecure Design", "https://top10.owasp.org/2021/A04_2021-Insecure_Design/"],
  "A05:2021": ["Security Misconfiguration", "https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/"],
  "A06:2021": [
    "Vulnerable and Outdated Components",
    "https://top10.owasp.org/2021/A06_2021-Vulnerable_and_Outdated_Components/",
  ],
  "A07:2021": [
    "Identification and Authentication Failures",
    "https://top10.owasp.org/2021/A07_2021-Identification_and_Authentication_Failures/",
  ],
  "A08:2021": [
    "Software and Data Integrity Failures",
    "https://top10.owasp.org/2021/A08_2021-Software_and_Data_Integrity_Failures/",
  ],
  "A09:2021": [
    "Security Logging and Monitoring Failures",
    "https://top10.owasp.org/2021/A09_2021-Security_Logging_and_Monitoring_Failures/",
  ],
  "A10:2021": [
    "Server Side Request Forgery (SSRF)",
    "https://top10.owasp.org/2021/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
  ],
  "A01:2017": ["Injection", "https://owasp.github.io/www-project-top-ten/2017/A1_2017-Injection.html"],
  "A02:2017": [
    "Broken Authentication",
    "https://owasp.github.io/www-project-top-ten/2017/A2_2017-Broken_Authentication.html",
  ],
  "A03:2017": [
    "Sensitive Data Exposure",
    "https://owasp.github.io/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure.html",
  ],
  "A04:2017": [
    "XML External Entities (XXE)",
    "https://owasp.github.io/www-project-top-ten/2017/A4_2017-XML_External_Entities_(XXE).html",
  ],
  "A05:2017": [
    "Broken Access Control",
    "https://owasp.github.io/www-project-top-ten/2017/A5_2017-Broken_Access_Control.html",
  ],
  "A06:2017": [
    "Security Misconfiguration",
    "https://owasp.github.io/www-project-top-ten/2017/A6_2017-Security_Misconfiguration.html",
  ],
  "A07:2017": [
    "Cross-Site Scripting (XSS)",
    "https://owasp.github.io/www-project-top-ten/2017/A7_2017-Cross-Site_Scripting_(XSS).html",
  ],
  "A08:2017": [
    "Insecure Deserialization",
    "https://owasp.github.io/www-project-top-ten/2017/A8_2017-Insecure_Deserialization.html",
  ],
  "A09:2017": [
    "Using Components with Known Vulnerabilities",
    "https://owasp.github.io/www-project-top-ten/2017/A9_2017-Using_Components_with_Known_Vulnerabilities.html",
  ],
  "A10:2017": [
    "Insufficient Logging & Monitoring",
    "https://owasp.github.io/www-project-top-ten/2017/A10_2017-Insufficient_Logging%2526Monitoring.html",
  ],
};

type CweNames = Record<string, string>;
let loaded: Promise<CweNames> | null = null;
const loadCweNames = () => (loaded ??= import("./cwe-names.json").then((m) => m.default.names as CweNames));

/**
 * Looks up `id`'s name and page. `cweNames` is null until the table loads; a
 * CWE id still gets its link before then. An id neither list knows keeps no
 * name and no link.
 */
export function weakness(id: string, cweNames: CweNames | null): Weakness {
  const cwe = /^CWE-(\d+)$/.exec(id);
  if (cwe) {
    return {
      id,
      name: cweNames?.[cwe[1]!] ?? null,
      href: `https://cwe.mitre.org/data/definitions/${cwe[1]}.html`,
    };
  }
  const owasp = OWASP[id];
  return { id, name: owasp?.[0] ?? null, href: owasp?.[1] ?? null };
}

/** The CWE name table, or null while it loads. */
export function useCweNames(): CweNames | null {
  const [names, setNames] = useState<CweNames | null>(null);
  useEffect(() => {
    let stale = false;
    void loadCweNames().then((n) => stale || setNames(n));
    return () => {
      stale = true;
    };
  }, []);
  return names;
}
