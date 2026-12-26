"""
Stage 3 citation validation — programmatic, not the model's word for it.

Every finding the model reports must cite a class_name + method_signature
that exists verbatim in the class manifest extracted in Stage 2. This module
cross-references every cited identifier against that manifest and drops
(never scores) any finding citing an identifier that doesn't exist.

This is the concrete implementation of the source spec's requirement:
"Before findings are reported, all cited class names and method signatures
are programmatically cross-referenced against the actual class manifest
extracted in Stage 2; findings citing non-existent identifiers are filtered
as hallucinations and excluded from the evidence inventory."
"""

from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import List, Set, Tuple

from app.contracts import Finding

# Extracts the leading identifier from a human-readable signature string,
# e.g. "onReceive(Context ctx, Intent intent)" -> "onReceive". Needed because
# the ground-truth manifest (built from Androguard) only has bare method
# names -- it doesn't carry JADX-style readable parameter lists, so we
# normalize the model's citation down to the same comparable form rather
# than requiring an exact string match that could never succeed.
_METHOD_NAME_PATTERN = re.compile(r"^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")


def _extract_method_name(signature: str) -> str:
    match = _METHOD_NAME_PATTERN.match(signature)
    return match.group(1) if match else signature.strip()


@dataclass
class ClassManifest:
    """The ground-truth set of (class_name, method_signature) pairs actually
    extracted from the APK in Stage 2. Findings are checked against this,
    never against the model's own claims about what exists."""
    class_names: Set[str] = field(default_factory=set)
    # method_signatures_by_class[class_name] = set of method signatures
    method_signatures_by_class: dict[str, Set[str]] = field(default_factory=dict)

    def has_class(self, class_name: str | None) -> bool:
        if class_name is None:
            return False
        return class_name in self.class_names

    def has_method(self, class_name: str | None, method_signature: str | None) -> bool:
        if class_name is None or method_signature is None:
            # A finding with no method signature is still valid if the class
            # exists (some findings are class-level, e.g. "this class is a
            # known malware-family marker" with no single method to cite).
            return self.has_class(class_name)
        method_name = _extract_method_name(method_signature)
        return method_name in self.method_signatures_by_class.get(class_name, set())


@dataclass
class ValidationResult:
    validated_findings: List[Finding]
    dropped_findings: List[Finding]
    hallucinated_citations_filtered: int


def validate_citations(findings: List[Finding], manifest: ClassManifest) -> ValidationResult:
    """
    Cross-reference every finding's cited class_name/method_signature against
    the real Stage 2 manifest. Findings citing identifiers absent from the
    manifest are dropped from the evidence inventory (not scored), and
    counted in hallucinated_citations_filtered.

    A finding with class_name=None is never dropped here (it may be a
    genuinely global/manifest-level observation like "obfuscation detected"),
    but any finding that DOES cite a class must have that class actually
    exist, and if it also cites a method, that method must exist on that class.
    """
    validated: List[Finding] = []
    dropped: List[Finding] = []

    for f in findings:
        if f.class_name is None:
            # No class cited — nothing to hallucinate-check against; pass through.
            f.citation_validated = True
            validated.append(f)
            continue

        if not manifest.has_class(f.class_name):
            dropped.append(f)
            continue

        if f.method_signature is not None and not manifest.has_method(f.class_name, f.method_signature):
            dropped.append(f)
            continue

        f.citation_validated = True
        validated.append(f)

    return ValidationResult(
        validated_findings=validated,
        dropped_findings=dropped,
        hallucinated_citations_filtered=len(dropped),
    )


def detect_embedded_string_only_findings(
    findings: List[Finding],
    api_call_confirmed_classes: Set[Tuple[str, str]],
) -> List[str]:
    """
    Prompt-injection safety net: a finding attributable ONLY to an embedded
    string constant (no corresponding API call confirming the behavior) must
    be flagged for analyst review rather than scored directly. Returns a list
    of finding_ids that should be added to `prompt_injection_flags` and
    excluded from ai_score_raw contribution (they're informational only until
    a human confirms them).

    api_call_confirmed_classes is the set of (class_name, method_signature)
    pairs where Stage 2 independently observed a real API call — i.e. the
    finding has more than just "the string looked scary" behind it.
    """
    flagged: List[str] = []
    for f in findings:
        key = (f.class_name, f.method_signature)
        if f.class_name is not None and key not in api_call_confirmed_classes:
            # This finding's class exists (it passed citation validation),
            # but Stage 2 never independently observed a matching API call —
            # meaning the model's claim rests only on string content, which
            # is exactly the vector an attacker can plant text into.
            flagged.append(f.finding_id)
    return flagged
