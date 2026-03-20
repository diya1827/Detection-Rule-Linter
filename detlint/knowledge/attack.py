"""
Subset of MITRE ATT&CK technique IDs for validation.

This covers the most common techniques referenced in Sigma rules.
A full list can be generated from the ATT&CK STIX data, but this
is sufficient for linting purposes.
"""

# ATT&CK tactic tags used in Sigma (attack.<tactic>)
VALID_TACTICS = {
    "attack.initial_access",
    "attack.execution",
    "attack.persistence",
    "attack.privilege_escalation",
    "attack.defense_evasion",
    "attack.credential_access",
    "attack.discovery",
    "attack.lateral_movement",
    "attack.collection",
    "attack.command_and_control",
    "attack.exfiltration",
    "attack.impact",
    "attack.resource_development",
    "attack.reconnaissance",
}

# Pattern: technique IDs are attack.tNNNN or attack.tNNNN.NNN
# Rather than hardcoding all ~700 techniques, we validate the format
# and maintain a set of known-valid IDs for the most common ones.

VALID_TECHNIQUE_PATTERN = r"^attack\.t\d{4}(\.\d{3})?$"

# Common technique IDs seen in Sigma rules (non-exhaustive, for heuristic checks)
COMMON_TECHNIQUES = {
    "attack.t1003", "attack.t1003.001", "attack.t1003.002", "attack.t1003.003",
    "attack.t1003.004", "attack.t1003.005", "attack.t1003.006",
    "attack.t1021", "attack.t1021.001", "attack.t1021.002", "attack.t1021.003",
    "attack.t1021.004", "attack.t1021.005", "attack.t1021.006",
    "attack.t1053", "attack.t1053.005",
    "attack.t1055", "attack.t1055.001", "attack.t1055.002", "attack.t1055.012",
    "attack.t1059", "attack.t1059.001", "attack.t1059.003", "attack.t1059.005",
    "attack.t1059.006", "attack.t1059.007",
    "attack.t1068",
    "attack.t1070", "attack.t1070.001", "attack.t1070.004", "attack.t1070.006",
    "attack.t1071", "attack.t1071.001", "attack.t1071.004",
    "attack.t1078",
    "attack.t1082",
    "attack.t1083",
    "attack.t1087", "attack.t1087.001", "attack.t1087.002",
    "attack.t1098",
    "attack.t1105",
    "attack.t1110", "attack.t1110.001", "attack.t1110.003",
    "attack.t1112",
    "attack.t1127", "attack.t1127.001",
    "attack.t1134", "attack.t1134.001", "attack.t1134.002",
    "attack.t1135",
    "attack.t1136", "attack.t1136.001",
    "attack.t1140",
    "attack.t1190",
    "attack.t1197",
    "attack.t1201",
    "attack.t1202",
    "attack.t1204", "attack.t1204.002",
    "attack.t1218", "attack.t1218.001", "attack.t1218.003", "attack.t1218.004",
    "attack.t1218.005", "attack.t1218.010", "attack.t1218.011",
    "attack.t1219",
    "attack.t1220",
    "attack.t1222",
    "attack.t1486",
    "attack.t1489",
    "attack.t1490",
    "attack.t1505", "attack.t1505.003",
    "attack.t1543", "attack.t1543.003",
    "attack.t1546", "attack.t1546.001", "attack.t1546.008", "attack.t1546.012",
    "attack.t1547", "attack.t1547.001",
    "attack.t1548", "attack.t1548.002",
    "attack.t1550", "attack.t1550.002", "attack.t1550.003",
    "attack.t1552", "attack.t1552.001",
    "attack.t1553", "attack.t1553.004",
    "attack.t1555", "attack.t1555.003",
    "attack.t1558", "attack.t1558.003",
    "attack.t1560",
    "attack.t1562", "attack.t1562.001", "attack.t1562.004",
    "attack.t1564", "attack.t1564.004",
    "attack.t1566", "attack.t1566.001", "attack.t1566.002",
    "attack.t1567",
    "attack.t1569", "attack.t1569.002",
    "attack.t1570",
    "attack.t1571",
    "attack.t1572",
    "attack.t1574", "attack.t1574.001", "attack.t1574.002", "attack.t1574.011",
    "attack.t1583",
    "attack.t1588",
    "attack.t1595",
}
