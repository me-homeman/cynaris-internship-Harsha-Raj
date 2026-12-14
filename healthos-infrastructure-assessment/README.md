# HealthOS Medical — Infrastructure Security Assessment (Task 2)

Defensive infrastructure enumeration, controlled lab validation, and CVSS-scored vulnerability register for **HealthOS Medical** ahead of migrating 500,000 patient records to AWS (`ap-south-1`).

## Repository Structure

```text
healthos-infrastructure-assessment/
├── README.md
├── docker-compose.yml                  # Isolated local lab environment
├── audit_checks/
│   └── tls_and_port_audit.py           # Defensive TLS 1.3 & port exposure verifier
└── scans/
    └── nmap_lab_baseline.txt           # Service & version enumeration output
```

## Key Findings Summary (CVSS Base Scores)

| Finding ID | Vulnerability | Affected Asset & Port | CVSS Score | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `INFRA-01` | End-of-Life Windows 7 & Active SMBv1 | 8 Agfa IMPAX PACS Servers (`445/TCP`, `3389/TCP`) | `9.8 (Critical)` | Disable SMBv1, isolate PACS VLAN, upgrade to Windows Server 2022 |
| `INFRA-02` | Unpatched Infusion Pump Firmware (`CVE-2024-33218`) | 34 BD Alaris Pumps (`80/TCP`, `443/TCP`) | `9.8 (Critical)` | Apply vendor firmware updates and enforce egress deny-all firewall rules |
| `INFRA-03` | Factory Default Credentials on Clinical IoMT | 28 Alaris Pumps & 18 Ventilators (`8080/TCP`) | `9.1 (Critical)` | Mandate 30-day password rotation and 802.1X certificate NAC |
| `INFRA-04` | Unauthenticated File Upload (`CVE-2020-35489`) | `patient.hospital.com` (`80/TCP`, `443/TCP`) | `8.8 (High)` | Upgrade Contact Form 7, deploy AWS WAF managed rules |
| `INFRA-05` | Single-Factor Clinician SSO Without Throttling | Federated EMR SSO (`443/TCP`) | `8.6 (High)` | Enforce FIDO2 MFA, 15-min idle logoff, and UEBA velocity alerts |
| `INFRA-06` | Unencrypted Medical Telemetry & DICOM (62% Non-mTLS) | IoMT Ward Links & PACS (`104/TCP`, `2575/TCP`) | `8.1 (High)` | Enforce internal PKI mTLS and TLS 1.3 on AWS transit |
| `INFRA-07` | Unlogged Non-MFA Vendor Remote Access | 14 Siemens ADVIA Analyzers (`5938/TCP`) | `8.0 (High)` | Replace TeamViewer with AWS Verified Access + session recording |
| `INFRA-08` | Flat VLAN Architecture Mixing Office & Clinical | All 4 Bengaluru Facilities | `7.8 (High)` | Micro-segment Office, Ward, IoMT, and PACS VLANs |
| `INFRA-09` | Over-Permissive Wildcard IAM Migration Roles | AWS DMS & S3 Staging | `7.5 (High)` | Apply least-privilege IAM policies and Permission Boundaries |
| `INFRA-10` | Legacy TLS 1.2 Ciphers on Public Endpoints | `patient.hospital.com` (`443/TCP`) | `5.9 (Medium)` | Enforce TLS 1.3 minimum policy and HSTS on AWS ALB |
