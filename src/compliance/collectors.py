"""Evidence collectors.

Each collector returns plain dicts shaped like the evidence an auditor would
ask for from that platform. Demo mode returns realistic, fictional data so
the whole pipeline runs free with no cloud account. A real deployment would
replace the demo payloads with read-only API calls (AWS Config / IAM
credential report, Azure Policy / Entra ID, GitHub API) keeping the same
shapes, so control tests do not change.
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone


def _days_ago(now: datetime, days: int) -> str:
    return (now - timedelta(days=days)).date().isoformat()


def collect_aws(now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    return {
        "source": "aws",
        "account_alias": "demo-prod",
        "identities": [
            {"name": "alice.admin", "type": "human", "mfa_enabled": True, "privileged": True},
            {"name": "bob.dev", "type": "human", "mfa_enabled": True, "privileged": False},
            {"name": "ci-deploy", "type": "service", "mfa_enabled": False, "privileged": False},
        ],
        "storage": [
            {"name": "demo-app-data", "kind": "s3", "encrypted_at_rest": True,
             "public_read": False, "tls_min_version": "1.2", "backup_enabled": True,
             "last_restore_test": _days_ago(now, 12)},
            {"name": "demo-archive", "kind": "s3", "encrypted_at_rest": True,
             "public_read": False, "tls_min_version": "1.2", "backup_enabled": True,
             "last_restore_test": _days_ago(now, 12)},
        ],
        "logging": {"service": "CloudTrail", "enabled": True, "centralized": True,
                    "retention_days": 365},
        "access_review": {"last_review_date": _days_ago(now, 30),
                          "stale_access_removed": True},
        "vulnerability_scan": {"last_scan_date": _days_ago(now, 7),
                               "critical_findings": [{"id": "CVE-DEMO-1", "age_days": 10}]},
        "privacy": {"data_inventory_updated": _days_ago(now, 20),
                    "deletion_requests": [{"id": "DEL-1", "completed_days": 20}]},
    }


def collect_azure(now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    return {
        "source": "azure",
        "subscription": "demo-prod",
        "identities": [
            {"name": "carol.admin@example.com", "type": "human", "mfa_enabled": True,
             "privileged": True},
            {"name": "dave.dev@example.com", "type": "human", "mfa_enabled": True,
             "privileged": False},
        ],
        "storage": [
            {"name": "demoappstorage", "kind": "storage-account",
             "encrypted_at_rest": True, "public_read": False,
             "tls_min_version": "1.2", "backup_enabled": True,
             "last_restore_test": _days_ago(now, 18)},
            # Intentional demo failure: shows how an exception is reported.
            {"name": "demolegacystorage", "kind": "storage-account",
             "encrypted_at_rest": True, "public_read": False,
             "tls_min_version": "1.0", "backup_enabled": True,
             "last_restore_test": _days_ago(now, 18)},
        ],
        "logging": {"service": "Azure Monitor / Log Analytics", "enabled": True,
                    "centralized": True, "retention_days": 180},
        "access_review": {"last_review_date": _days_ago(now, 45),
                          "stale_access_removed": True},
        "vulnerability_scan": {"last_scan_date": _days_ago(now, 5),
                               "critical_findings": []},
        "privacy": {"data_inventory_updated": _days_ago(now, 20),
                    "deletion_requests": [{"id": "DEL-2", "completed_days": 30}]},
    }


def collect_github(now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    return {
        "source": "github",
        "organization": "demo-org",
        "identities": [
            {"name": "erin-maintainer", "type": "human", "mfa_enabled": True,
             "privileged": True},
            {"name": "frank-dev", "type": "human", "mfa_enabled": True,
             "privileged": False},
        ],
        "repositories": [
            {"name": "demo-app", "default_branch_protected": True,
             "required_reviews": 1, "required_status_checks": True},
            # Intentional demo failure: shows how an exception is reported.
            {"name": "demo-legacy-tool", "default_branch_protected": False,
             "required_reviews": 0, "required_status_checks": False},
        ],
        "logging": {"service": "GitHub audit log", "enabled": True,
                    "centralized": True, "retention_days": 180},
        "access_review": {"last_review_date": _days_ago(now, 60),
                          "stale_access_removed": True},
    }


def collect_all(now: datetime | None = None) -> dict:
    """Collect evidence from every source, keyed by source name."""
    now = now or datetime.now(timezone.utc)
    return {"aws": collect_aws(now), "azure": collect_azure(now),
            "github": collect_github(now)}
