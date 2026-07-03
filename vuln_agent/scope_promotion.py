from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vuln_agent.memory import MemoryStore
from vuln_agent.runs import write_json


@dataclass(frozen=True)
class ScopePromotionResult:
    promoted_hosts: list[str] = field(default_factory=list)
    skipped_hosts: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.promoted_hosts)


def promote_assets_to_scope(
    *,
    store: MemoryStore,
    run_id: str,
    metadata: dict[str, Any],
    asset_ids: list[int] | None = None,
    hosts: list[str] | None = None,
) -> ScopePromotionResult:
    assets = load_assets_to_promote(store, run_id, asset_ids, hosts)
    scope = metadata.get("scope") if isinstance(metadata.get("scope"), dict) else {}
    allowed_domains = unique_strings(scope.get("allowed_domains", []))
    allowed_ips = unique_strings(scope.get("allowed_ips", []))
    promoted_hosts: list[str] = []
    skipped_hosts: list[str] = []
    stale_tool_run_ids = fetch_stale_out_of_scope_tool_run_ids(store, run_id)

    for asset in assets:
        host = normalize_host(asset.get("host"))
        if not host:
            continue
        if asset.get("scope_status") == "out_of_scope":
            skipped_hosts.append(host)
            continue
        if is_ip_like(host):
            if host not in allowed_ips:
                allowed_ips.append(host)
        elif host not in allowed_domains:
            allowed_domains.append(host)
        promoted_hosts.append(host)
        store.update_asset_scope_status_for_run(run_id, int(asset["id"]), "in_scope")

    if promoted_hosts:
        scope["allowed_domains"] = allowed_domains
        scope["allowed_ips"] = allowed_ips
        metadata["scope"] = scope
        persist_metadata_scope(metadata)
        update_target_scope_json(store, run_id, scope)
        store.insert_observation(
            run_id=run_id,
            source_tool="agent_scope",
            observation_type="scope_promotion",
            value={
                "promoted_hosts": promoted_hosts,
                "skipped_hosts": skipped_hosts,
                "stale_tool_run_ids": stale_tool_run_ids,
                "allowed_domains": allowed_domains,
                "allowed_ips": allowed_ips,
            },
            confidence=1.0,
        )

    return ScopePromotionResult(promoted_hosts=promoted_hosts, skipped_hosts=skipped_hosts)


def fetch_stale_out_of_scope_tool_run_ids(store: MemoryStore, run_id: str) -> list[int]:
    rows = fetch_all(
        store,
        """
        SELECT id
        FROM tool_runs
        WHERE run_id = ? AND error_type = 'out_of_scope'
        ORDER BY id
        """,
        (run_id,),
    )
    return [int(row["id"]) for row in rows if row.get("id") is not None]


def load_assets_to_promote(
    store: MemoryStore,
    run_id: str,
    asset_ids: list[int] | None,
    hosts: list[str] | None,
) -> list[dict[str, Any]]:
    if asset_ids:
        placeholders = ",".join("?" for _ in asset_ids)
        return fetch_all(
            store,
            f"""
            SELECT id, host, scope_status
            FROM assets
            WHERE run_id = ? AND id IN ({placeholders})
            ORDER BY id
            """,
            (run_id, *asset_ids),
        )
    normalized_hosts = [host for host in (normalize_host(item) for item in hosts or []) if host]
    if normalized_hosts:
        placeholders = ",".join("?" for _ in normalized_hosts)
        return fetch_all(
            store,
            f"""
            SELECT id, host, scope_status
            FROM assets
            WHERE run_id = ? AND lower(host) IN ({placeholders})
            ORDER BY id
            """,
            (run_id, *normalized_hosts),
        )
    return fetch_all(
        store,
        """
        SELECT id, host, scope_status
        FROM assets
        WHERE run_id = ? AND scope_status = 'candidate'
        ORDER BY id
        """,
        (run_id,),
    )


def persist_metadata_scope(metadata: dict[str, Any]) -> None:
    run_dir = metadata.get("run_dir")
    if not run_dir:
        raise ValueError("Run metadata is missing run_dir.")
    metadata_path = Path(str(run_dir)) / "metadata.json"
    write_json(metadata_path, metadata)


def update_target_scope_json(store: MemoryStore, run_id: str, scope: dict[str, Any]) -> None:
    with store.connect() as connection:
        connection.execute(
            """
            UPDATE targets
            SET scope_json = ?
            WHERE run_id = ?
            """,
            (store_dump_json(scope), run_id),
        )
        connection.commit()


def fetch_all(store: MemoryStore, query: str, params: tuple[Any, ...]) -> list[dict[str, Any]]:
    with store.connect() as connection:
        return [dict(row) for row in connection.execute(query, params).fetchall()]


def unique_strings(value: Any) -> list[str]:
    result: list[str] = []
    for item in value if isinstance(value, list) else []:
        normalized = normalize_host(item)
        if normalized and normalized not in result:
            result.append(normalized)
    return result


def normalize_host(value: Any) -> str:
    return str(value or "").strip().lower().rstrip(".")


def is_ip_like(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def store_dump_json(value: Any) -> str:
    from vuln_agent.memory.store import dump_json

    return dump_json(value)
