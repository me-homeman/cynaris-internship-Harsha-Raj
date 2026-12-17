# HealthOS Medical — Week 6: Web & API Security Assessment

Defensive web application and REST API security review for **HealthOS Medical** (`patient.hospital.com` and `api.patient.hospital.com`) covering **OWASP Top 10:2025** (`A01`–`A10`) and **OWASP API Security Top 10 (2023)** (`API1`–`API10`), protecting 500,000 patient ePHI records migrating to AWS (`ap-south-1`).

## Repository Contents

```text
healthos-web-api-assessment/
├── README.md
├── docs/
│   └── conceptual_poc_matrix.md          # Annotated conceptual validation flows & impact
├── data/
│   └── healthos_week6_findings.csv       # 14 findings mapped to OWASP + CVSS scores
└── defensive_checks/
    └── api_security_posture_check.py     # Non-destructive header, TLS & config verifier
```

## Summary Metrics

- **Total Findings:** 14
- **Mean CVSS Base Score:** 8.1 (Median: 8.1, Range: 6.5–9.1)
- **Severity Breakdown:** 2 Critical, 11 High, 1 Medium
- **Framework Coverage:** 10/10 OWASP Top 10:2025 · 10/10 OWASP API Security Top 10 (2023)

## Key Findings Matrix

| ID | Vulnerability | OWASP Web (2025) | OWASP API (2023) | CVSS | Severity |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `WEB-01` | Broken Object Level Authorization (BOLA / IDOR) | `A01:2025` | `API1:2023` | `8.8` | High |
| `WEB-02` | Broken Function Level Authorization (BFLA) | `A01:2025` | `API5:2023` | `8.8` | High |
| `WEB-03` | Server-Side Request Forgery (SSRF) | `A01:2025` | `API7:2023` | `8.6` | High |
| `WEB-04` | Security Misconfiguration (CORS & Headers) | `A02:2025` | `API8:2023` | `6.5` | Medium |
| `WEB-05` | Supply Chain & Outdated Plugin (CVE-2020-35489) | `A03:2025` | `N/A (Web)` | `8.8` | High |
| `WEB-06` | Cryptographic Failures (Weak TLS & Token Exposure) | `A04:2025` | `N/A (Web)` | `7.4` | High |
| `WEB-07` | Injection Risk (SQLi & Stored XSS) | `A05:2025` | `N/A (Web)` | `9.1` | Critical |
| `WEB-08` | Insecure Design & Business Flow Abuse | `A06:2025` | `API6:2023` | `7.5` | High |
| `WEB-09` | Authentication Failures & Weak JWT Handling | `A07:2025` | `API2:2023` | `9.1` | Critical |
| `WEB-10` | Integrity Failures & BOPLA / Mass Assignment | `A08:2025` | `API3:2023` | `8.1` | High |
| `WEB-11` | Logging Failures & Unrestricted Resource Use | `A09:2025` | `API4:2023` | `7.5` | High |
| `WEB-12` | Mishandling of Exceptional Conditions | `A10:2025` | `N/A (Web)` | `8.2` | High |
| `API-13` | Improper Inventory Management (Shadow API) | `A02:2025` | `API9:2023` | `7.5` | High |
| `API-14` | Unsafe Consumption of Third-Party APIs | `A08:2025` | `API10:2023` | `7.3` | High |
