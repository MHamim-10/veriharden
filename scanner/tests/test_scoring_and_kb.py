from veriharden_scanner.catalog import CHECKS, result
from veriharden_scanner.remediation import SNIPPET_PLATFORMS, load_knowledge_base
from veriharden_scanner.results import Severity, Status, compute_fingerprint
from veriharden_scanner.scoring import calculate_score


def test_perfect_score():
    results = [result(check_id, Status.PASS, "ok") for check_id in CHECKS]
    score = calculate_score(results)
    assert (score.score, score.complete) == (100, True)


def test_deductions_and_warn_half():
    results = [
        result("hsts", Status.FAIL, "x", severity=Severity.MEDIUM),  # 8
        result("csp", Status.WARN, "x", severity=Severity.LOW),  # 1.5
        result("dns-spf", Status.FAIL, "x", severity=Severity.LOW),  # 3
    ]
    assert calculate_score(results).score == 88  # 100 - 12.5 = 87.5 -> rounds half up


def test_category_caps():
    results = [result("tls-certificate-trusted", Status.FAIL, "x", severity=Severity.CRITICAL)] * 3
    score = calculate_score(results)
    assert score.deductions["tls"] == 50
    assert score.score == 50


def test_errors_make_score_incomplete_except_informational_checks():
    assert calculate_score([result("hsts", Status.ERROR, "x")]).complete is False
    assert calculate_score([result("dns-caa", Status.ERROR, "x")]).complete is True


def test_severity_is_info_for_non_findings():
    assert result("hsts", Status.PASS, "ok", severity=Severity.CRITICAL).severity == Severity.INFO


def test_fingerprint_is_stable_and_subject_specific():
    assert compute_fingerprint("cookie-secure", "sid") == compute_fingerprint("cookie-secure", "sid")
    assert compute_fingerprint("cookie-secure", "sid") != compute_fingerprint("cookie-secure", "other")
    assert len(compute_fingerprint("hsts")) == 32


def test_every_check_has_remediation_guidance():
    kb = load_knowledge_base()
    assert set(kb) == set(CHECKS)
    for entry in kb.values():
        assert entry.version >= 1
        assert entry.description and entry.risk and entry.fix_summary
        assert set(entry.snippets) <= set(SNIPPET_PLATFORMS)
