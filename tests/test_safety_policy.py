import pytest

from vuln_agent.safety.policy import RiskLevel, RiskPolicy
from vuln_agent.safety.rate_limit import RateLimit


def test_risk_policy_from_config() -> None:
    policy = RiskPolicy.from_config(
        {
            "allow_passive": True,
            "allow_active": False,
            "allow_intrusive": False,
        }
    )

    assert policy.is_allowed(RiskLevel.PASSIVE) is True
    assert policy.is_allowed(RiskLevel.ACTIVE) is False
    assert policy.is_allowed(RiskLevel.INTRUSIVE) is False


def test_rate_limit_computes_min_delay() -> None:
    rate_limit = RateLimit.from_config({"max_requests_per_second": 2})

    assert rate_limit.max_requests_per_second == 2
    assert rate_limit.min_delay_seconds == 0.5


def test_rate_limit_rejects_non_positive_values() -> None:
    with pytest.raises(ValueError, match="greater than 0"):
        RateLimit.from_config({"max_requests_per_second": 0})
