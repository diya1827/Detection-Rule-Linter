from detlint.checks.mitre import MitreTagCheck
from detlint.parsers.sigma import parse_sigma

check = MitreTagCheck()


def test_bad_rule_no_tags():
    rule = parse_sigma("tests/fixtures/bad_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "MITRE_MISSING" in ids


def test_good_rule_has_valid_tags():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "MITRE_MISSING" not in ids
    assert "MITRE_NO_ATTACK_TAGS" not in ids
    assert "MITRE_INVALID_TAG" not in ids
