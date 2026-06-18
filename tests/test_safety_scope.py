from vuln_agent.safety.scope import (
    AssetScopeStatus,
    build_scope,
    classify_discovered_url,
    is_url_allowed,
    normalize_target,
)


def test_normalize_url_target() -> None:
    target = normalize_target("https://Example.com:8443/path?q=1")

    assert target.raw == "https://Example.com:8443/path?q=1"
    assert target.normalized == "https://example.com:8443"
    assert target.kind == "domain"
    assert target.host == "example.com"
    assert target.scheme == "https"
    assert target.port == 8443


def test_normalize_ip_target() -> None:
    target = normalize_target("192.168.1.10")

    assert target.normalized == "192.168.1.10"
    assert target.kind == "ip"
    assert target.host == "192.168.1.10"


def test_build_scope_allows_same_domain_and_subdomains() -> None:
    scope = build_scope(
        "example.com",
        {
            "default_schemes": ["https", "http"],
            "default_ports": [],
            "max_depth": None,
        },
    )

    assert is_url_allowed("https://example.com/login", scope) is True
    assert is_url_allowed("https://example.com:8443/login", scope) is True
    assert is_url_allowed("https://api.example.com/v1", scope) is True
    assert classify_discovered_url("https://evil-example.com", scope) == AssetScopeStatus.CANDIDATE
    assert is_url_allowed("ftp://example.com/file", scope) is False


def test_build_scope_enforces_ports() -> None:
    scope = build_scope(
        "https://example.com",
        {
            "default_schemes": ["https"],
            "default_ports": [443],
            "max_depth": 3,
        },
    )

    assert is_url_allowed("https://example.com", scope) is True
    assert is_url_allowed("https://example.com:8443", scope) is False


def test_build_scope_with_no_configured_ports_allows_any_port() -> None:
    scope = build_scope(
        "https://example.com:8443",
        {
            "default_schemes": ["https"],
            "default_ports": [],
            "max_depth": None,
        },
    )

    assert scope.allowed_ports == ()
    assert is_url_allowed("https://example.com:8443", scope) is True
    assert is_url_allowed("https://example.com:9443", scope) is True


def test_build_scope_for_ip_target() -> None:
    scope = build_scope(
        "10.0.0.1",
        {
            "default_schemes": ["http"],
            "default_ports": [],
            "max_depth": None,
        },
    )

    assert scope.allowed_ips == ("10.0.0.1",)
    assert is_url_allowed("http://10.0.0.1", scope) is True
    assert is_url_allowed("http://10.0.0.2", scope) is False
    assert classify_discovered_url("http://10.0.0.2", scope) == AssetScopeStatus.CANDIDATE


def test_candidate_assets_can_be_disabled() -> None:
    scope = build_scope(
        "example.com",
        {
            "discovery_mode": "broad",
            "candidate_assets_enabled": False,
            "default_schemes": ["https"],
            "default_ports": [],
            "max_depth": None,
        },
    )

    assert classify_discovered_url("https://other.example.net", scope) == AssetScopeStatus.OUT_OF_SCOPE
