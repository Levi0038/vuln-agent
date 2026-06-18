from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class RiskLevel(StrEnum):
    PASSIVE = "passive"
    ACTIVE = "active"
    INTRUSIVE = "intrusive"


@dataclass(frozen=True)
class RiskPolicy:
    allow_passive: bool
    allow_active: bool
    allow_intrusive: bool

    @classmethod
    def from_config(cls, safety_config: dict[str, Any]) -> "RiskPolicy":
        return cls(
            allow_passive=bool(safety_config.get("allow_passive", True)),
            allow_active=bool(safety_config.get("allow_active", False)),
            allow_intrusive=bool(safety_config.get("allow_intrusive", False)),
        )

    def is_allowed(self, risk_level: RiskLevel | str) -> bool:
        level = RiskLevel(str(risk_level))
        if level == RiskLevel.PASSIVE:
            return self.allow_passive
        if level == RiskLevel.ACTIVE:
            return self.allow_active
        return self.allow_intrusive

    def to_dict(self) -> dict[str, bool]:
        return {
            "allow_passive": self.allow_passive,
            "allow_active": self.allow_active,
            "allow_intrusive": self.allow_intrusive,
        }
