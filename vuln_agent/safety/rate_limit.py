from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RateLimit:
    max_requests_per_second: float

    @classmethod
    def from_config(cls, safety_config: dict[str, Any]) -> "RateLimit":
        value = float(safety_config.get("max_requests_per_second", 2))
        if value <= 0:
            raise ValueError("max_requests_per_second must be greater than 0.")
        return cls(max_requests_per_second=value)

    @property
    def min_delay_seconds(self) -> float:
        return 1.0 / self.max_requests_per_second

    def to_dict(self) -> dict[str, float]:
        return {
            "max_requests_per_second": self.max_requests_per_second,
            "min_delay_seconds": self.min_delay_seconds,
        }
