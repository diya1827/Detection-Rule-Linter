from pathlib import Path

from detlint.core.models import Rule
from detlint.coverage import analyze_coverage, extract_technique_tags
from detlint.knowledge.threat_model import load_threat_model, normalize_technique
from detlint.parsers.sigma import parse_sigma
from detlint.reporters.coverage import coverage_to_dict


# A small, self-contained threat model for deterministic assertions.
MODEL = {
    "Execution": ["attack.t1059"],
    "Command and Control": ["attack.t1105"],
    "Impact": ["attack.t1486"],  # deliberately left uncovered
}


def _rule(title, tags):
    return Rule(title=title, tags=tags)


# ── technique extraction ─────────────────────────────────────────

def test_extract_technique_tags_ignores_tactics():
    rule = parse_sigma("tests/fixtures/good_rule.yml")
    techs = extract_technique_tags(rule)
    # Only technique tags, not tactic tags like 'attack.execution'.
    assert techs == {"attack.t1059.001", "attack.t1105"}


def test_normalize_technique_forms():
    assert normalize_technique("T1059") == "attack.t1059"
    assert normalize_technique("attack.T1059.001") == "attack.t1059.001"


# ── coverage analysis ────────────────────────────────────────────

def test_subtechnique_covers_parent_in_model():
    # Rule tagged with a sub-technique should cover the parent in the model.
    rules = [_rule("PS download", ["attack.t1059.001", "attack.t1105"])]
    result = analyze_coverage(rules, MODEL)

    assert result.coverage_by_technique["attack.t1059"]  # covered
    assert result.coverage_by_technique["attack.t1105"]  # covered
    assert result.coverage_by_technique["attack.t1486"] == []  # blind spot
    assert result.covered_technique_count == 2
    assert result.total_techniques == 3
    assert result.coverage_percentage == round(100 * 2 / 3, 1)
    assert "attack.t1486" in result.uncovered_techniques


def test_unmapped_rule_is_flagged():
    rules = [
        _rule("mapped", ["attack.t1059"]),
        _rule("no tags at all", []),
        Rule(title="only a tactic", tags=["attack.execution"]),
    ]
    result = analyze_coverage(rules, MODEL)

    assert "no tags at all" in result.unmapped_rules
    assert "only a tactic" in result.unmapped_rules
    assert "mapped" not in result.unmapped_rules


def test_by_tactic_breakdown():
    rules = [_rule("exec only", ["attack.t1059"])]
    result = analyze_coverage(rules, MODEL)

    tactics = {tc.tactic: tc for tc in result.by_tactic}
    assert tactics["Execution"].covered == ["attack.t1059"]
    assert tactics["Impact"].uncovered == ["attack.t1486"]


def test_full_coverage_reports_no_gaps():
    rules = [_rule("covers all", ["attack.t1059", "attack.t1105", "attack.t1486"])]
    result = analyze_coverage(rules, MODEL)

    assert result.uncovered_techniques == []
    assert result.coverage_percentage == 100.0


# ── report serialisation ─────────────────────────────────────────

def test_coverage_to_dict_shape():
    result = analyze_coverage([_rule("r", ["attack.t1059"])], MODEL)
    d = coverage_to_dict(result)
    assert d["total_techniques"] == 3
    assert d["covered_techniques"] == 1
    assert "by_tactic" in d and "uncovered_techniques" in d


# ── custom threat-model loading ──────────────────────────────────

def test_load_threat_model_flat_list(tmp_path: Path):
    f = tmp_path / "tm.yml"
    f.write_text("- T1059\n- attack.t1105\n", encoding="utf-8")
    model = load_threat_model(f)
    assert model == {"Threats": ["attack.t1059", "attack.t1105"]}


def test_load_threat_model_grouped(tmp_path: Path):
    f = tmp_path / "tm.yml"
    f.write_text("Execution:\n  - T1059\nImpact:\n  - t1486\n", encoding="utf-8")
    model = load_threat_model(f)
    assert model["Execution"] == ["attack.t1059"]
    assert model["Impact"] == ["attack.t1486"]
