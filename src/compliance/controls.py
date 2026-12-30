"""Continuous control tests.

Each test takes the full evidence dict and returns a result dict:
{passed: bool, evidence: [str, ...], failures: [str, ...]}.
Tests are deliberately small, deterministic, and read-only: they judge
evidence, they never change a system.
"""
from __future__ import annotations
from datetime import date, datetime, timezone


def _result(evidence, failures):
    return {"passed": not failures, "evidence": evidence, "failures": failures}


def _all(evidence, key):
    for source, payload in evidence.items():
        for item in payload.get(key, []) or []:
            yield source, item


def _age_days(iso_date: str, today: date) -> int:
    return (today - date.fromisoformat(iso_date)).days


def test_mfa_enforced(evidence, today=None):
    ev, fail = [], []
    for source, ident in _all(evidence, "identities"):
        if ident.get("type") != "human":
            continue
        ev.append(f"{source}: {ident['name']} mfa_enabled={ident['mfa_enabled']}")
        if not ident["mfa_enabled"]:
            fail.append(f"{source}: human identity {ident['name']} has no MFA")
    return _result(ev, fail)


def test_encryption_at_rest(evidence, today=None):
    ev, fail = [], []
    for source, item in _all(evidence, "storage"):
        ev.append(f"{source}: {item['name']} encrypted_at_rest={item['encrypted_at_rest']}")
        if not item["encrypted_at_rest"]:
            fail.append(f"{source}: {item['name']} is not encrypted at rest")
    return _result(ev, fail)


def _tls_at_least(version: str, minimum=(1, 2)) -> bool:
    try:
        return tuple(int(p) for p in str(version).split(".")) >= minimum
    except ValueError:
        return False


def test_encryption_in_transit(evidence, today=None):
    ev, fail = [], []
    for source, item in _all(evidence, "storage"):
        ev.append(f"{source}: {item['name']} tls_min_version={item['tls_min_version']}")
        if not _tls_at_least(item["tls_min_version"]):
            fail.append(f"{source}: {item['name']} allows TLS {item['tls_min_version']} (< 1.2)")
    return _result(ev, fail)


def test_logging_enabled(evidence, today=None):
    ev, fail = [], []
    for source, payload in evidence.items():
        log = payload.get("logging") or {}
        ev.append(f"{source}: {log.get('service')} enabled={log.get('enabled')} "
                  f"centralized={log.get('centralized')} retention_days={log.get('retention_days')}")
        if not log.get("enabled") or not log.get("centralized"):
            fail.append(f"{source}: logging not enabled/centralized")
        if (log.get("retention_days") or 0) < 90:
            fail.append(f"{source}: log retention under 90 days")
    return _result(ev, fail)


def test_privileged_access_review(evidence, today=None):
    today = today or datetime.now(timezone.utc).date()
    ev, fail = [], []
    for source, payload in evidence.items():
        review = payload.get("access_review") or {}
        age = _age_days(review["last_review_date"], today)
        ev.append(f"{source}: last privileged review {review['last_review_date']} ({age}d ago), "
                  f"stale_access_removed={review.get('stale_access_removed')}")
        if age > 90:
            fail.append(f"{source}: privileged access review is {age} days old (> 90)")
        if not review.get("stale_access_removed"):
            fail.append(f"{source}: stale privileged access was not removed")
    return _result(ev, fail)


def test_backups_tested(evidence, today=None):
    today = today or datetime.now(timezone.utc).date()
    ev, fail = [], []
    for source, item in _all(evidence, "storage"):
        age = _age_days(item["last_restore_test"], today)
        ev.append(f"{source}: {item['name']} backup_enabled={item['backup_enabled']} "
                  f"last_restore_test={item['last_restore_test']} ({age}d ago)")
        if not item["backup_enabled"]:
            fail.append(f"{source}: {item['name']} has backups disabled")
        if age > 30:
            fail.append(f"{source}: {item['name']} restore test is {age} days old (> 30)")
    return _result(ev, fail)


def test_no_public_storage(evidence, today=None):
    ev, fail = [], []
    for source, item in _all(evidence, "storage"):
        ev.append(f"{source}: {item['name']} public_read={item['public_read']}")
        if item["public_read"]:
            fail.append(f"{source}: {item['name']} is publicly readable")
    return _result(ev, fail)


def test_vulnerability_management(evidence, today=None):
    today = today or datetime.now(timezone.utc).date()
    ev, fail = [], []
    for source, payload in evidence.items():
        scan = payload.get("vulnerability_scan")
        if not scan:
            continue
        age = _age_days(scan["last_scan_date"], today)
        ev.append(f"{source}: last scan {scan['last_scan_date']} ({age}d ago), "
                  f"critical findings={len(scan['critical_findings'])}")
        if age > 30:
            fail.append(f"{source}: vulnerability scan is {age} days old (> 30)")
        for finding in scan["critical_findings"]:
            if finding["age_days"] > 30:
                fail.append(f"{source}: critical {finding['id']} open {finding['age_days']} days")
    return _result(ev, fail)


def test_branch_protection(evidence, today=None):
    ev, fail = [], []
    for source, repo in _all(evidence, "repositories"):
        ev.append(f"{source}: {repo['name']} protected={repo['default_branch_protected']} "
                  f"required_reviews={repo['required_reviews']} "
                  f"status_checks={repo['required_status_checks']}")
        if not repo["default_branch_protected"] or repo["required_reviews"] < 1 \
                or not repo["required_status_checks"]:
            fail.append(f"{source}: {repo['name']} lacks branch protection / review / checks")
    return _result(ev, fail)


def test_privacy_requests(evidence, today=None):
    today = today or datetime.now(timezone.utc).date()
    ev, fail = [], []
    for source, payload in evidence.items():
        privacy = payload.get("privacy")
        if not privacy:
            continue
        age = _age_days(privacy["data_inventory_updated"], today)
        ev.append(f"{source}: data inventory updated {privacy['data_inventory_updated']} ({age}d ago)")
        if age > 90:
            fail.append(f"{source}: data inventory is {age} days old (> 90)")
        for req in privacy["deletion_requests"]:
            ev.append(f"{source}: deletion {req['id']} completed in {req['completed_days']}d")
            if req["completed_days"] > 45:
                fail.append(f"{source}: deletion {req['id']} took {req['completed_days']}d (> 45)")
    return _result(ev, fail)


TESTS = {name: fn for name, fn in list(globals().items())
         if name.startswith("test_") and callable(fn)}
