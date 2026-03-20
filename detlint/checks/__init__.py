from detlint.checks.base import BaseCheck
from detlint.checks.case_sensitivity import CaseSensitivityCheck
from detlint.checks.condition_logic import ConditionLogicCheck
from detlint.checks.context import ContextCheck
from detlint.checks.false_positives import FalsePositiveCheck
from detlint.checks.field_misuse import FieldMisuseCheck
from detlint.checks.hardcoded_paths import HardcodedPathCheck
from detlint.checks.metadata import MetadataCheck
from detlint.checks.mitre import MitreTagCheck
from detlint.checks.severity import SeverityCheck
from detlint.checks.too_narrow import TooNarrowCheck
from detlint.checks.wildcards import WildcardCheck

ALL_CHECKS: list[BaseCheck] = [
    MetadataCheck(),
    MitreTagCheck(),
    ConditionLogicCheck(),
    ContextCheck(),
    WildcardCheck(),
    CaseSensitivityCheck(),
    FalsePositiveCheck(),
    SeverityCheck(),
    HardcodedPathCheck(),
    TooNarrowCheck(),
    FieldMisuseCheck(),
]
