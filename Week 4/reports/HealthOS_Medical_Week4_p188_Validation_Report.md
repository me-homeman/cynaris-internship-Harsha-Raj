# HealthOS Medical — Week 4: All 5 Architecture Domains Reviewed (AWS p188)

**Client:** HealthOS Medical (Bengaluru, 1,500 staff, 500,000 patient records)  
**Target Environment:** AWS `ap-south-1` migration  
**Acceptance Criterion:** `All 5 architecture domains reviewed`  
**Primary Skill Applied:** **Access Control**  
**Reference Data:** `p188_aws_environment.json` *(not present in offline sandbox; validator script included)*  
**Safety Mode:** Read-only AWS review · Offline JSON validation · Zero real ePHI  

## 1. Executive Summary
- **Evaluated Items:** 12 across all 5 architecture domains
- **Confirmed:** 6 (5 High, 1 Medium)
- **False Positives Removed:** 2 (`P188-LM-02`, `P188-NS-02`)
- **Needs More Data:** 4 (`P188-AC-03`, `P188-AC-04`, `P188-DE-02`, `P188-IR-02`) — explicitly pending raw `p188_aws_environment.json` inspection
- **Acceptance Criteria Status:** 4/7 Met, 3/7 Partly Met

![Severity Ranking Chart](../images/HealthOS_Week4_p188_Severity_Chart.png)

## 2. Refined & Prioritised Findings Register

| ID | Domain | Finding | Status | CVSS | Severity | Priority | Recommendation |
|---|---|---|---|---:|---|---|---|
| P188-AC-01 | Access Control | Over-Permissive Wildcard IAM Migration Roles | **Confirmed** | 8.2 | High | P0 (0-30 Days) | Replace wildcard (*) actions and resources with scoped least-privilege policies validated by IAM Access Analyzer. |
| P188-AC-02 | Access Control | Single-Factor Clinician SSO Without MFA or 15-Min Timeout | **Confirmed** | 8.6 | High | P0 (0-30 Days) | Enforce phishing-resistant MFA, login throttling, automated leave-status revocation, and 15-minute EMR session timeout. |
| P188-AC-03 | Access Control | Unmonitored Non-MFA Vendor Cross-Account / Remote Access | **Needs More Data** | 8.0 | High (Pending) | P0 (Verify JSON) | Inspect p188_aws_environment.json trust policies for ExternalId/MFA conditions; move vendors to time-bound JIT access. |
| P188-AC-04 | Access Control | Long-Lived IAM Access Keys & Inactive Privileged Accounts | **Needs More Data** | 7.5 | High (Pending) | P1 (Verify JSON) | Run validate_p188_aws_environment.py on the raw JSON to flag keys >90 days and migrate workloads to IAM roles. |
| P188-DE-01 | Data Encryption | Legacy TLS 1.2 Cipher Suites on Public Endpoints | **Confirmed** | 5.9 | Medium | P2 (60-90 Days) | Disable deprecated TLS ciphers and enforce TLS 1.3 across all internet-facing endpoints. |
| P188-DE-02 | Data Encryption | At-Rest KMS CMK Encryption & Rotation on ePHI S3/RDS | **Needs More Data** | 7.9 | High (Pending) | P1 (Verify JSON) | Verify KMS key rotation and SSE-KMS/RDS storage encryption flags directly in p188_aws_environment.json. |
| P188-LM-01 | Logging & Monitoring | Multi-Region CloudTrail, GuardDuty & VPC Flow Log Coverage | **Confirmed** | 7.4 | High | P1 (30-60 Days) | Ensure multi-region CloudTrail, GuardDuty, and VPC Flow Logs write to immutable S3 Object Lock with 180-day CERT-In retention. |
| P188-LM-02 | Logging & Monitoring | Missing CloudTrail Data Events on Public Branding S3 Bucket | **False Positive** | 0.0 | None (Removed) | Closed | Excluded from clinical remediation queue; bucket stores only public static branding assets with zero ePHI. |
| P188-NS-01 | Network Segmentation | Permissive Security Group / Flat VPC-to-Clinical Trust Boundary | **Confirmed** | 7.8 | High | P1 (30-60 Days) | Enforce 4-tier VPC subnet isolation (Clinical IoMT, PACS/Lab, Corporate, DMZ) with deny-by-default NACLs and Security Groups. |
| P188-NS-02 | Network Segmentation | Exposed HTTP Port 8082 Flagged as Production Endpoint | **False Positive** | 0.0 | None (Removed) | Closed | Excluded from production risk register; confirmed as local simulation container only. |
| P188-IR-01 | Incident Response | Unclear Escalation Ownership for 6-Hour CERT-In & DPDP Reporting | **Confirmed** | 7.2 | High | P1 (30-60 Days) | Publish RACI matrix with explicit 6-hour CERT-In and DPDP breach triggers and validate via quarterly tabletop drills. |
| P188-IR-02 | Incident Response | AWS Backup Vault Lock & 48-Hour Restore Drill Evidence | **Needs More Data** | 6.8 | Medium (Pending) | P2 (Verify JSON) | Verify Vault Lock configuration in p188_aws_environment.json and attach signed restore drill logs. |

## 3. Acceptance Criteria Proof (`All 5 architecture domains reviewed`)

| Check ID | Domain / Check | Criterion | Status | Exact Evidence | Pre-Submission Fix |
|---|---|---|---|---|---|
| AC-CHK-01 | Data Encryption | Verify KMS CMK encryption, key rotation, and TLS 1.3 enforcement across endpoints | **Partly Met** | P188-DE-01 confirmed; P188-DE-02 flagged Needs More Data pending raw p188_aws_environment.json KMS/S3/RDS check | Included offline JSON validator rules for KMS rotation and SSE-KMS/RDS encryption |
| AC-CHK-02 | Access Control | Validate least-privilege IAM, MFA, session timeouts, vendor trust policies, and key hygiene | **Partly Met** | P188-AC-01 & P188-AC-02 confirmed; P188-AC-03 & P188-AC-04 flagged Needs More Data pending raw p188_aws_environment.json inspection | Built evidence/validate_p188_aws_environment.py to check IAM wildcards, MFA, access keys, and ExternalId trust policies |
| AC-CHK-03 | Logging & Monitoring | Validate CloudTrail/GuardDuty/Flow Log coverage and remove non-ePHI false positives | **Met** | P188-LM-01 confirmed against CERT-In 180-day requirement; P188-LM-02 removed as False Positive | Documented non-ePHI exclusion rationale in register |
| AC-CHK-04 | Network Segmentation | Validate 4-tier VPC segmentation and remove isolated local lab false positives | **Met** | P188-NS-01 confirmed; P188-NS-02 (127.0.0.1:8082 lab replica) removed as False Positive | Mapped target deny-by-default NACLs/Security Groups across 4 tiers |
| AC-CHK-05 | Incident Response | Verify escalation ownership, CERT-In/DPDP reporting, and immutable backup recovery | **Partly Met** | P188-IR-01 confirmed; P188-IR-02 Vault Lock & restore drill logs pending verification | Defined RACI escalation actions and flagged exact backup evidence gap |
| AC-CHK-06 | False Positive Removal & Ranking | Re-test findings, mark Confirmed / False Positive / Needs More Data, rank CVSS, map fixes | **Met** | 12 items evaluated: 6 Confirmed, 2 False Positives removed, 4 Needs More Data; ranked CVSS 8.6 down to 5.9 | Generated CSV register and severity ranking chart |
| AC-CHK-07 | Evidence & Safety Boundaries | Read-only/offline review, zero real ePHI, reproducible validation script and honest provenance | **Met** | validate_p188_aws_environment.py + validation_run_output.log explicitly note absent raw JSON rather than inventing output | Packaged CLI-ready validator accepting any local p188_aws_environment.json path |

## 4. Re-Running Against Your Local `p188_aws_environment.json`
```bash
python3 evidence/validate_p188_aws_environment.py path/to/p188_aws_environment.json
```
