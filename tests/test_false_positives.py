from detlint.checks.false_positives import FalsePositiveCheck
from detlint.parsers.sigma import parse_sigma

check = FalsePositiveCheck()


def test_bad_rule_no_fp_section():
    rule = parse_sigma("tests/fixtures/bad_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "FP_MISSING" in ids


def test_good_rule_has_fp_section():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "FP_MISSING" not in ids


def test_hash_rule_low_effort_fp():
    rule = parse_sigma("tests/fixtures/hash_only.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "FP_LOW_EFFORT" in ids
