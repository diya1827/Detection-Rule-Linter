from detlint.checks.case_sensitivity import CaseSensitivityCheck
from detlint.parsers.sigma import parse_sigma

check = CaseSensitivityCheck()


def test_bad_rule_single_case():
    rule = parse_sigma("tests/fixtures/bad_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "CASE_SINGLE" in ids


def test_good_rule_still_has_case_warnings():
    # Even the good rule has some lowercase-only patterns on case-variable fields
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "CASE_SINGLE" in ids
