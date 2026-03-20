from detlint.checks.metadata import MetadataCheck
from detlint.parsers.sigma import parse_sigma

check = MetadataCheck()


def test_bad_rule_missing_metadata():
    rule = parse_sigma("tests/fixtures/bad_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "META_DESCRIPTION" in ids
    assert "META_AUTHOR" in ids
    assert "META_DATE" in ids
    assert "META_STATUS" in ids


def test_good_rule_passes_metadata():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "META_TITLE" not in ids
    assert "META_DESCRIPTION" not in ids
    assert "META_AUTHOR" not in ids
    assert "META_DATE" not in ids


def test_bad_rule_has_title_so_no_title_finding():
    rule = parse_sigma("tests/fixtures/bad_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "META_TITLE" not in ids
