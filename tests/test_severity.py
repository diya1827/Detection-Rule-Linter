from detlint.checks.severity import SeverityCheck
from detlint.parsers.sigma import parse_sigma

check = SeverityCheck()


def test_bad_rule_severity_too_low():
    rule = parse_sigma("tests/fixtures/bad_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "SEV_TOO_LOW" in ids


def test_good_rule_severity_ok():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "SEV_MISSING" not in ids
    assert "SEV_TOO_LOW" not in ids
    assert "SEV_TOO_HIGH" not in ids
