from detlint.checks.context import ContextCheck
from detlint.parsers.sigma import parse_sigma

check = ContextCheck()


def test_no_context_flags_bare_process():
    rule = parse_sigma("tests/fixtures/no_context.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "CTX_NO_CONTEXT" in ids


def test_no_context_flags_single_field():
    rule = parse_sigma("tests/fixtures/no_context.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "CTX_SINGLE_FIELD" in ids


def test_good_rule_has_context():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "CTX_NO_CONTEXT" not in ids
