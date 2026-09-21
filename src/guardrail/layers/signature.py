"""
Signature-based detection layer.

Loads injection rules from a YAML policy file and scans text for matches.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class RuleMatch:
    """A single rule that matched against the input."""

    rule_id: str
    description: str
    severity: str
    matched_text: str
    pattern: str


@dataclass
class SignatureResult:
    """The result of running signature detection on input."""

    matched: bool
    matches: list[RuleMatch] = field(default_factory=list)

    @property
    def highest_severity(self) -> str | None:
        """Return the most severe level among matches, or None."""
        if not self.matches:
            return None
        order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        return max(self.matches, key=lambda m: order.get(m.severity, 0)).severity


class SignatureDetector:
    """
    Signature-based prompt injection detector.

    Loads rules from a YAML policy file at construction time, compiles
    the regex patterns, and provides a `scan(text)` method.
    """

    def __init__(self, policy_path: str | Path) -> None:
        self.policy_path = Path(policy_path)
        self.rules: list[dict] = []
        self._load_policy()

    def _load_policy(self) -> None:
        """Read and parse the YAML policy file."""
        if not self.policy_path.exists():
            raise FileNotFoundError(f"Policy file not found: {self.policy_path}")

        with self.policy_path.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        if not data or "rules" not in data:
            raise ValueError(f"Invalid policy file (no 'rules' key): {self.policy_path}")

        self.rules = data["rules"]

    def scan(self, text: str) -> SignatureResult:
        """Scan the given text against all loaded rules."""
        matches: list[RuleMatch] = []

        for rule in self.rules:
            for pattern in rule["patterns"]:
                try:
                    regex = re.compile(pattern)
                except re.error:
                    continue

                match = regex.search(text)
                if match:
                    matches.append(
                        RuleMatch(
                            rule_id=rule["id"],
                            description=rule["description"],
                            severity=rule["severity"],
                            matched_text=match.group(0),
                            pattern=pattern,
                        )
                    )

        return SignatureResult(matched=bool(matches), matches=matches)