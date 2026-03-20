from detlint.checks.hardcoded_paths import HardcodedPathCheck
from detlint.parsers.sigma import parse_sigma

check = HardcodedPathCheck()


def test_hardcoded_path_flagged():
    rule = parse_sigma("tests/fixtures/hardcoded_path.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "PATH_HARDCODED" in ids


def test_good_rule_no_hardcoded_paths():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "PATH_HARDCODED" not in ids
