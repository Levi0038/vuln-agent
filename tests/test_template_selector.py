import json
from pathlib import Path

from vuln_agent.analysis.fingerprint import build_fingerprint
from vuln_agent.analysis.template_selector import select_nuclei_templates
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run
from vuln_agent.safety import build_scope


def make_store(tmp_path: Path) -> tuple[MemoryStore, str]:
    config = load_config(project_root=tmp_path)
    scope = build_scope("https://example.com", config.safety)
    record = create_run("https://example.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    return store, record.run_id


def test_build_fingerprint_from_assets_endpoints_and_observations(tmp_path: Path) -> None:
    store, run_id = make_store(tmp_path)
    store.insert_asset(
        run_id=run_id,
        host="example.com",
        source="test",
        scope_status="in_scope",
        service="http",
        title="WordPress site",
        tech={"server": "nginx", "technologies": ["WordPress", "PHP"]},
    )
    store.insert_endpoint(run_id, "https://example.com/wp-login.php", "test")
    store.insert_endpoint(run_id, "https://example.com/swagger-ui/index.html", "test")
    store.insert_observation(
        run_id=run_id,
        source_tool="web_probe",
        observation_type="web_probe",
        value={"headers": {"Server": "nginx", "X-Powered-By": "PHP/8.1"}},
        confidence=1.0,
    )

    fingerprint = build_fingerprint(store, run_id)

    assert "wordpress" in fingerprint["technologies"]
    assert "nginx" in fingerprint["technologies"]
    assert "php" in fingerprint["technologies"]
    assert "swagger" in fingerprint["technologies"]
    assert "api" in fingerprint["categories"]
    assert "https://example.com/wp-login.php" in fingerprint["interesting_paths"]


def test_select_nuclei_templates_uses_fingerprint_tags_without_index(tmp_path: Path) -> None:
    store, run_id = make_store(tmp_path)
    mapping_path = tmp_path / "mapping.yaml"
    mapping_path.write_text(
        """
technologies:
  wordpress:
    aliases: [wordpress]
    categories: [cms]
    tags: [wordpress, wp, exposure]
    template_paths: [http/exposures/]
endpoint_labels:
  api:
    tags: [api, exposure]
    template_paths: [http/exposures/]
""",
        encoding="utf-8",
    )
    store.insert_asset(
        run_id=run_id,
        host="example.com",
        source="test",
        scope_status="in_scope",
        tech={"technologies": ["WordPress"]},
    )

    plan = select_nuclei_templates(
        store,
        run_id,
        {
            "templates": [],
            "tags": ["exposure", "misconfig", "cve"],
            "severity": ["low", "medium", "high", "critical"],
            "template_selection": {
                "enabled": True,
                "mapping_path": str(mapping_path),
                "templates_root": "",
                "fallback_tags": ["exposure"],
                "excluded_tags": ["dos"],
            },
        },
        tmp_path,
    )

    assert plan.mode == "auto_tags"
    assert "wordpress" in plan.tags
    assert "wp" in plan.tags
    assert "dos" in plan.exclude_tags
    assert plan.templates == []
    assert plan.fingerprint["technologies"] == ["wordpress"]


def test_select_nuclei_templates_prefers_indexed_templates(tmp_path: Path) -> None:
    store, run_id = make_store(tmp_path)
    mapping_path = tmp_path / "mapping.yaml"
    mapping_path.write_text(
        """
technologies:
  spring:
    aliases: [spring, actuator]
    categories: [java]
    tags: [spring, actuator, exposure]
    template_paths: [http/exposures/]
    path_keywords: [actuator]
""",
        encoding="utf-8",
    )
    templates_root = tmp_path / "nuclei-templates"
    template_path = templates_root / "http" / "exposures" / "spring-actuator.yaml"
    template_path.parent.mkdir(parents=True)
    template_path.write_text(
        """
id: spring-actuator
info:
  name: Spring Actuator Exposure
  severity: high
  tags: spring,actuator,exposure
requests: []
""",
        encoding="utf-8",
    )
    noisy_path = templates_root / "http" / "fuzzing" / "dos.yaml"
    noisy_path.parent.mkdir(parents=True)
    noisy_path.write_text(
        """
id: noisy
info:
  name: Noisy Check
  severity: high
  tags: spring,dos
requests: []
""",
        encoding="utf-8",
    )
    store.insert_endpoint(run_id, "https://example.com/actuator/env", "test")

    plan = select_nuclei_templates(
        store,
        run_id,
        {
            "templates": [],
            "tags": ["exposure"],
            "severity": ["low", "medium", "high", "critical"],
            "template_selection": {
                "enabled": True,
                "mapping_path": str(mapping_path),
                "templates_root": str(templates_root),
                "excluded_tags": ["dos"],
                "min_score": 20,
            },
        },
        tmp_path,
    )

    assert plan.mode == "auto_templates"
    assert str(template_path) in plan.templates
    assert str(noisy_path) not in plan.templates
    assert plan.tags == []


def test_selection_plan_can_be_persisted_as_observation(tmp_path: Path) -> None:
    store, run_id = make_store(tmp_path)
    plan = select_nuclei_templates(
        store,
        run_id,
        {
            "templates": [],
            "tags": ["exposure"],
            "severity": ["low"],
            "template_selection": {"enabled": True, "mapping_path": "", "templates_root": ""},
        },
        tmp_path,
    )

    store.insert_observation(
        run_id,
        "nuclei_selector",
        "nuclei_template_plan",
        plan.to_observation(),
        0.85,
    )

    row = store.fetch_one(
        "SELECT value_json FROM observations WHERE run_id = ? AND type = ?",
        (run_id, "nuclei_template_plan"),
    )
    assert json.loads(row["value_json"])["mode"] == "auto_tags"
