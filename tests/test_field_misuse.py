from detlint.checks.field_misuse import FieldMisuseCheck
from detlint.parsers.sigma import parse_sigma

check = FieldMisuseCheck()


def test_proc_name_in_cmdline_flagged():
    rule = parse_sigma("tests/fixtures/proc_in_cmdline.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "FIELD_PROC_IN_CMDLINE" in ids


def test_good_rule_not_flagged():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    findings = check.run(rule)

    ids = [f.check_id for f in findings]
    assert "FIELD_PROC_IN_CMDLINE" not in ids
