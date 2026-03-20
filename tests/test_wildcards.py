from detlint.checks.wildcards import WildcardCheck
from detlint.parsers.sigma import parse_sigma

check = WildcardCheck()


def test_bad_rule_redundant_wildcards():
    rule = parse_sigma("tests/fixtures/bad_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "WILD_REDUNDANT" in ids


def test_good_rule_no_wildcard_issues():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "WILD_REDUNDANT" not in ids
    assert "WILD_DOUBLE" not in ids
    assert "WILD_EXCESSIVE" not in ids
