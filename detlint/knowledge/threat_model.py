"""Baseline threat model for detection coverage.

Threat modeling for detection engineering means naming the threats you care
about *before* checking whether you can see them. Here a "threat model" is a set
of MITRE ATT&CK techniques — the adversary behaviours an organisation expects to
face — grouped by the ATT&CK tactic (kill-chain phase) they belong to.

`DEFAULT_THREAT_MODEL` is a sensible baseline spanning the full kill chain; a
team can override it with its own model via `load_threat_model(path)` (a YAML
file of techniques). The coverage analyzer then answers: which modelled threats
do our rules actually detect, and where are the blind spots?
"""

from __future__ import annotations

import re
from pathlib import Path

from ruamel.yaml import YAML

# A baseline threat model: priority ATT&CK techniques across every tactic.
# Parent-technique granularity — a rule tagged with a sub-technique (t1059.001)
# counts as covering its parent (t1059). Tune per environment.
DEFAULT_THREAT_MODEL: dict[str, list[str]] = {
    "Initial Access": ["attack.t1566", "attack.t1190", "attack.t1078"],
    "Execution": ["attack.t1059", "attack.t1204"],
    "Persistence": ["attack.t1053", "attack.t1543", "attack.t1547"],
    "Privilege Escalation": ["attack.t1068", "attack.t1548"],
    "Defense Evasion": ["attack.t1070", "attack.t1562", "attack.t1218"],
    "Credential Access": ["attack.t1003", "attack.t1110", "attack.t1555"],
    "Discovery": ["attack.t1082", "attack.t1087"],
    "Lateral Movement": ["attack.t1021"],
    "Collection": ["attack.t1560"],
    "Command and Control": ["attack.t1071", "attack.t1105"],
    "Exfiltration": ["attack.t1567"],
    "Impact": ["attack.t1486", "attack.t1490"],
}

_TECHNIQUE_RE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")


def normalize_technique(tag: str) -> str:
    """Normalise a technique id to canonical 'attack.tNNNN[.NNN]' form.

    Accepts 'T1059', 't1059', 'attack.T1059' etc.
    """
    tag = str(tag).strip().lower()
    if not tag.startswith("attack."):
        tag = f"attack.{tag}"
    return tag


def parent_technique(tag: str) -> str:
    """Return the parent technique id ('attack.t1059.001' -> 'attack.t1059')."""
    tag = normalize_technique(tag)
    return tag.split(".", 2)[0] + "." + tag.split(".")[1]


def flatten(model: dict[str, list[str]]) -> set[str]:
    """All techniques in a threat model, normalised, as a flat set."""
    return {normalize_technique(t) for techs in model.values() for t in techs}


def load_threat_model(path: str | Path) -> dict[str, list[str]]:
    """Load a custom threat model from YAML.

    Supported shapes:
      - a mapping of tactic -> [techniques] (same as DEFAULT_THREAT_MODEL), or
      - a flat list of techniques (grouped under a single "Threats" bucket), or
      - {"techniques": [...]}.
    """
    yaml = YAML(typ="safe")
    with open(path) as f:
        raw = yaml.load(f)

    if isinstance(raw, dict) and "techniques" in raw:
        raw = raw["techniques"]

    if isinstance(raw, list):
        return {"Threats": [normalize_technique(t) for t in raw]}

    if isinstance(raw, dict):
        return {
            str(tactic): [normalize_technique(t) for t in (techs or [])]
            for tactic, techs in raw.items()
        }

    raise ValueError(f"{path}: unrecognised threat-model format")
