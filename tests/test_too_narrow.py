from detlint.checks.too_narrow import TooNarrowCheck
from detlint.parsers.sigma import parse_sigma

check = TooNarrowCheck()


def test_hash_only_rule_flagged():
    rule = parse_sigma("tests/fixtures/hash_only.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "NARROW_HASH_ONLY" in ids


def test_good_rule_not_flagged():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "NARROW_HASH_ONLY" not in ids
    assert "NARROW_IP_ONLY" not in ids
