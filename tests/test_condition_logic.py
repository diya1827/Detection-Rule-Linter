from detlint.checks.condition_logic import ConditionLogicCheck
from detlint.parsers.sigma import parse_sigma

check = ConditionLogicCheck()


def test_typo_condition_undefined_ref():
    rule = parse_sigma("tests/fixtures/typo_condition.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "COND_UNDEFINED_REF" in ids


def test_typo_condition_unused_selection():
    rule = parse_sigma("tests/fixtures/typo_condition.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "COND_UNUSED_SELECTION" in ids


def test_good_rule_condition_ok():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "COND_UNDEFINED_REF" not in ids
    assert "COND_MISSING" not in ids
    assert "COND_UNUSED_SELECTION" not in ids
