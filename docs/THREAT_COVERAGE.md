# Threat-Coverage Analysis

Linting individual rules answers *"is this rule well-formed?"*. Threat-coverage
analysis answers a **threat-modeling** question about the whole rule set: *given
the threats we care about, which do we actually detect, and where are the blind
spots?*

## The threat model
A threat model here is a set of MITRE ATT&CK techniques — the adversary
behaviours you expect to face — grouped by tactic (kill-chain phase). A built-in
baseline (`detlint/knowledge/threat_model.py`) spans the full kill chain, from
Initial Access to Impact. Teams override it with their own:

```yaml
# my-threat-model.yml — grouped by tactic
Initial Access:
  - T1566   # Phishing
  - T1190   # Exploit Public-Facing Application
Credential Access:
  - T1003   # OS Credential Dumping
Impact:
  - T1486   # Data Encrypted for Impact (ransomware)
```

A flat list (`- T1566`) also works and is grouped under a single bucket.

## Usage

```bash
# Coverage of a rules directory against the built-in baseline
detlint-coverage rules/

# Against a custom threat model, failing CI below 60% coverage
detlint-coverage rules/ --threat-model my-threat-model.yml --min-coverage 60

# Machine-readable output
detlint-coverage rules/ --format json
```

## What it reports
- **Coverage %** — modelled techniques with at least one detecting rule.
- **Per-tactic breakdown** — coverage and gaps for each kill-chain phase, so you
  see *where* the blind spots cluster (e.g. strong on Execution, blind on
  Exfiltration).
- **Blind spots** — modelled threats with zero rules.
- **Unmapped rules** — rules tagged with no ATT&CK technique, which can't be tied
  to any modelled threat and so can't be reasoned about.

## How matching works
Matching is at parent-technique granularity: a rule tagged with a sub-technique
(`attack.t1059.001`) covers its parent (`attack.t1059`) in the model, and a rule
tagged with a parent covers modelled sub-techniques of it. This mirrors how
detection engineers reason about coverage — detecting *any* PowerShell abuse
counts toward covering "Command and Scripting Interpreter."
