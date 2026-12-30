# Continuous Compliance Audit Report

- Collected: 2026-12-30T12:01:12.841997+00:00
- Evidence snapshot SHA-256: `b7b3f136bfa83749f9469d9b6f40e14bd152a9f3886f051d705c125bfdb1e65a`
- Posture: **8/10 controls passing (80%)**
- Mode: demo data (fictional AWS / Azure / GitHub evidence)

## Control results

| ID | Control | Status | Severity | Owner | Frameworks |
|---|---|---|---|---|---|
| CC-01 | MFA enforced for human access | **PASS** | high | Identity Engineering | NIST 800-53: IA-2(1), IA-2(2); ISO 27001:2022: A.5.17, A.8.5; PCI DSS v4: 8.4.2, 8.5.1; SOX ITGC: Logical access - authentication; CCPA: Reasonable security procedures (Cal. Civ. Code 1798.150) - supporting control |
| CC-02 | Encryption at rest enabled | **PASS** | high | Platform Engineering | NIST 800-53: SC-28, SC-12; ISO 27001:2022: A.8.24; PCI DSS v4: 3.5.1, 3.6.1; SOX ITGC: Data protection - encryption; CCPA: Reasonable security procedures - supporting control |
| CC-03 | Encryption in transit (TLS 1.2+) | **FAIL** | high | Platform Engineering | NIST 800-53: SC-8, SC-23; ISO 27001:2022: A.8.24, A.5.14; PCI DSS v4: 4.2.1; SOX ITGC: Data protection - transmission; CCPA: Reasonable security procedures - supporting control |
| CC-04 | Centralized logging enabled with retention | **PASS** | high | Security Operations | NIST 800-53: AU-2, AU-6, AU-11; ISO 27001:2022: A.8.15, A.5.28; PCI DSS v4: 10.2.1, 10.5.1; SOX ITGC: Monitoring - audit trails |
| CC-05 | Privileged access reviewed within 90 days | **PASS** | high | Identity Engineering | NIST 800-53: AC-2(3), AC-6(7); ISO 27001:2022: A.5.15, A.5.18; PCI DSS v4: 7.2.4, 7.2.5; SOX ITGC: Logical access - periodic review |
| CC-06 | Backups enabled and restore-tested within 30 days | **PASS** | medium | Platform Engineering | NIST 800-53: CP-6, CP-9, CP-4; ISO 27001:2022: A.8.13, A.5.30; PCI DSS v4: 12.10.1; SOX ITGC: Backup and recovery |
| CC-07 | No publicly exposed storage | **PASS** | critical | Cloud Security | NIST 800-53: AC-3, SC-7; ISO 27001:2022: A.5.15, A.8.3; PCI DSS v4: 1.3.1, 2.2.2; SOX ITGC: Logical access - configuration; CCPA: Reasonable security procedures - supporting control |
| CC-08 | Vulnerability scanning current, no overdue criticals | **PASS** | high | Vulnerability Management | NIST 800-53: RA-5, SI-2; ISO 27001:2022: A.8.8; PCI DSS v4: 6.3.3, 11.3.1; SOX ITGC: Change and patch management |
| CC-09 | Branch protection requires code review | **FAIL** | medium | Developer Platform | NIST 800-53: CM-3, SA-11; ISO 27001:2022: A.8.25, A.8.32; PCI DSS v4: 6.2.3, 6.5.1; SOX ITGC: Change management - segregation of duties |
| CC-10 | Personal-data inventory and deletion requests within SLA | **PASS** | medium | Privacy Engineering | NIST 800-53: PM-5, SI-12; ISO 27001:2022: A.5.34, A.5.33; PCI DSS v4: 3.3.1; SOX ITGC: Data retention; CCPA: Consumer deletion rights (1798.105) and records of requests (1798.130) |

## Evidence and findings

### CC-01 — MFA enforced for human access (PASS)
- Evidence: aws: alice.admin mfa_enabled=True
- Evidence: aws: bob.dev mfa_enabled=True
- Evidence: azure: carol.admin@example.com mfa_enabled=True
- Evidence: azure: dave.dev@example.com mfa_enabled=True
- Evidence: github: erin-maintainer mfa_enabled=True
- Evidence: github: frank-dev mfa_enabled=True

### CC-02 — Encryption at rest enabled (PASS)
- Evidence: aws: demo-app-data encrypted_at_rest=True
- Evidence: aws: demo-archive encrypted_at_rest=True
- Evidence: azure: demoappstorage encrypted_at_rest=True
- Evidence: azure: demolegacystorage encrypted_at_rest=True

### CC-03 — Encryption in transit (TLS 1.2+) (FAIL)
- Evidence: aws: demo-app-data tls_min_version=1.2
- Evidence: aws: demo-archive tls_min_version=1.2
- Evidence: azure: demoappstorage tls_min_version=1.2
- Evidence: azure: demolegacystorage tls_min_version=1.0
- **Failure:** azure: demolegacystorage allows TLS 1.0 (< 1.2)

### CC-04 — Centralized logging enabled with retention (PASS)
- Evidence: aws: CloudTrail enabled=True centralized=True retention_days=365
- Evidence: azure: Azure Monitor / Log Analytics enabled=True centralized=True retention_days=180
- Evidence: github: GitHub audit log enabled=True centralized=True retention_days=180

### CC-05 — Privileged access reviewed within 90 days (PASS)
- Evidence: aws: last privileged review 2026-11-30 (30d ago), stale_access_removed=True
- Evidence: azure: last privileged review 2026-11-15 (45d ago), stale_access_removed=True
- Evidence: github: last privileged review 2026-10-31 (60d ago), stale_access_removed=True

### CC-06 — Backups enabled and restore-tested within 30 days (PASS)
- Evidence: aws: demo-app-data backup_enabled=True last_restore_test=2026-12-18 (12d ago)
- Evidence: aws: demo-archive backup_enabled=True last_restore_test=2026-12-18 (12d ago)
- Evidence: azure: demoappstorage backup_enabled=True last_restore_test=2026-12-12 (18d ago)
- Evidence: azure: demolegacystorage backup_enabled=True last_restore_test=2026-12-12 (18d ago)

### CC-07 — No publicly exposed storage (PASS)
- Evidence: aws: demo-app-data public_read=False
- Evidence: aws: demo-archive public_read=False
- Evidence: azure: demoappstorage public_read=False
- Evidence: azure: demolegacystorage public_read=False

### CC-08 — Vulnerability scanning current, no overdue criticals (PASS)
- Evidence: aws: last scan 2026-12-23 (7d ago), critical findings=1
- Evidence: azure: last scan 2026-12-25 (5d ago), critical findings=0

### CC-09 — Branch protection requires code review (FAIL)
- Evidence: github: demo-app protected=True required_reviews=1 status_checks=True
- Evidence: github: demo-legacy-tool protected=False required_reviews=0 status_checks=False
- **Failure:** github: demo-legacy-tool lacks branch protection / review / checks

### CC-10 — Personal-data inventory and deletion requests within SLA (PASS)
- Evidence: aws: data inventory updated 2026-12-10 (20d ago)
- Evidence: aws: deletion DEL-1 completed in 20d
- Evidence: azure: data inventory updated 2026-12-10 (20d ago)
- Evidence: azure: deletion DEL-2 completed in 30d

## Exceptions

- **CC-03 Encryption in transit (TLS 1.2+)** (high) — owner: Platform Engineering, due: 2027-01-29
  - azure: demolegacystorage allows TLS 1.0 (< 1.2)
- **CC-09 Branch protection requires code review** (medium) — owner: Developer Platform, due: 2027-01-29
  - github: demo-legacy-tool lacks branch protection / review / checks

Verify this report's evidence: re-hash the snapshot payload with SHA-256 over canonical JSON and compare to the hash above.
