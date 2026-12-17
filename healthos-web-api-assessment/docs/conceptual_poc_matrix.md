# Annotated Conceptual Validation Flows & Impact Analysis

All validations were designed as non-destructive architectural and configuration checks against isolated staging representations of HealthOS Medical's portal and API layer. No production hospital assets or live patient records were targeted.

| Finding ID | Target Flow | Conceptual Request / Test Pattern | Expected Safe Behavior vs. Current Gap | Clinical & Compliance Impact |
| :--- | :--- | :--- | :--- | :--- |
| `WEB-01` | Object Access (`BOLA`) | Authenticated Patient A requests `GET /api/v1/patients/<other_patient_id>/records` | Expected `403 Forbidden`; gap permits `200 OK` without ownership check | Cross-patient ePHI disclosure (HIPAA / DISHA breach) |
| `WEB-02` | Function Access (`BFLA`) | Low-privilege token invokes `GET /api/v1/admin/exports/audit-log` | Expected `403 Forbidden`; gap lacks route-level role guard | Unauthorized audit export and admin action abuse |
| `WEB-03` | Outbound Fetch (`SSRF`) | `POST /api/v1/dicom/import-url` with `{"url": "<internal_metadata_placeholder>"}` | Expected domain-allowlist rejection; gap permits internal subnet reach | Exposure of cloud credentials or internal PACS hosts |
| `WEB-04` | Browser & Header Policy | `OPTIONS /api/v1/...` with untrusted `Origin` header | Expected strict origin allowlist and CSP/HSTS; gap reflects origin | Cross-origin credentialed read and metadata disclosure |
| `WEB-05` | Upload Component (`CVE-2020-35489`) | Benign multipart upload check on staging Contact Form 7 v5.3.2 | Expected MIME/extension allowlist + patch; gap skips strict validation | Portal defacement risk and untrusted file persistence |
| `WEB-06` | Transport & URL Hygiene | TLS cipher check on `:443` and inspection of query parameters | Expected TLS 1.3 + opaque IDs; gap allows legacy TLS 1.2 & plain IDs | Interception risk and ePHI leakage into proxy logs |
| `WEB-07` | Query & Output Handling | Safe special-character validation probe on search and intake note fields | Expected parameterized SQL & escaped HTML; gap interprets untrusted input | Unauthorized database access and clinician session risk |
| `WEB-08` | Business Flow Quotas | Repeated booking/OTP workflow checks on staging endpoint | Expected CAPTCHA & throttling; gap accepts unbounded requests | Clinic appointment disruption and SMS cost exhaustion |
| `WEB-09` | Token & SSO Validation | Check MFA requirement, JWT `alg` pinning, and `exp` enforcement | Expected `401 Unauthorized` & MFA prompt; gap trusts single-factor/weak tokens | Account takeover mirroring prior `DR.RAJAN` incident |
| `WEB-10` | Object Property Binding | `PATCH /api/v1/patients/me` with extra field `{"<restricted_role_field>": "<elevated_value>"}` | Expected unknown-field rejection (`400`); gap binds unrestricted properties | Privilege escalation and unintended PII field exposure |
| `WEB-11` | Pagination & Alerting | Large-page query check (`limit=<excessive_value>`) and alert verification | Expected max page cap (`429`) + SIEM alert; gap serves bulk data silently | High-velocity exfiltration goes undetected |
| `WEB-12` | Exception Handling | Malformed request header triggering auth middleware timeout | Expected fail-closed (`401`/`503`); gap swallows error and continues | Authentication bypass during transient service faults |
| `API-13` | Shadow API Discovery | Compare gateway routes against active OpenAPI spec (`/api/v0/`, `/swagger-ui/`) | Expected deprecated paths disabled; gap keeps legacy routes reachable | Unmonitored endpoints bypass WAF and rate controls |
| `API-14` | Partner Webhook Trust | Unsigned partner JSON callback sent to `/api/v1/webhooks/lab-results` | Expected HMAC rejection (`401`) + schema validation; gap ingests payload | Poisoned lab status data enters clinical workflow |
