from __future__ import annotations

from pathlib import Path

from ruamel.yaml import YAML

from detlint.core.models import LogSource, Rule


def parse_sigma(path: str | Path) -> Rule:
    """Parse a Sigma YAML rule file into a Rule object."""

    path = Path(path)
    yaml = YAML()
    yaml.preserve_quotes = True

    with open(path) as f:
        raw = yaml.load(f)

    if not isinstance(raw, dict):
        raise ValueError(f"{path}: not a valid Sigma rule (expected YAML mapping)")

    # Parse logsource block
    ls_raw = raw.get("logsource") or {}
    logsource = LogSource(
        category=ls_raw.get("category"),
        product=ls_raw.get("product"),
        service=ls_raw.get("service"),
    )

    # Parse tags — normalise to plain strings
    tags_raw = raw.get("tags") or []
    tags = [str(t) for t in tags_raw]

    # Parse false positives
    fp_raw = raw.get("falsepositives") or []
    if isinstance(fp_raw, str):
        fp_raw = [fp_raw]
    falsepositives = [str(fp) for fp in fp_raw]

    # Parse references
    refs_raw = raw.get("references") or []
    if isinstance(refs_raw, str):
        refs_raw = [refs_raw]
    references = [str(r) for r in refs_raw]

    # Parse detection block — keep as raw dict for checks to inspect
    detection = dict(raw.get("detection") or {})

    return Rule(
        title=raw.get("title"),
        description=raw.get("description"),
        author=raw.get("author"),
        date=str(raw.get("date")) if raw.get("date") is not None else None,
        status=raw.get("status"),
        level=raw.get("level"),
        references=references,
        tags=tags,
        falsepositives=falsepositives,
        logsource=logsource,
        detection=detection,
        raw=dict(raw),
        file_path=str(path),
    )
