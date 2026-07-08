from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import base64
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

from vuln_agent.safety import RiskLevel
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolResult, ToolSpec
from vuln_agent.tools.recon import USER_AGENT


DEFAULT_SOURCES = [
    "crtsh",
    "oneforall",
    "ksubdomain",
    "hunter",
    "fofa",
    "quake",
    "zerozone",
    "daydaymap",
    "threatbook",
    "zoomeye",
    "shodan",
]
PLATFORM_ENV = {
    "hunter": ("HUNTER_API_KEY",),
    "fofa": ("FOFA_EMAIL", "FOFA_KEY"),
    "quake": ("QUAKE_TOKEN",),
    "zerozone": ("ZEROZONE_TOKEN", "ZERO_ZONE_TOKEN"),
    "daydaymap": ("DAYDAYMAP_TOKEN",),
    "threatbook": ("THREATBOOK_API_KEY",),
    "zoomeye": ("ZOOMEYE_API_KEY",),
    "shodan": ("SHODAN_API_KEY",),
}
HOST_PATTERN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)


class AssetDiscoveryTool(BaseTool):
    spec = ToolSpec(
        name="asset_discovery",
        description="Discover related subdomains and Internet-exposure assets via crt.sh, OneForAll, ksubdomain verification, and configured mapping platforms.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=60,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        target = extract_asset_target(raw_input)
        sources = raw_input.get("sources")
        if isinstance(sources, str):
            selected_sources = [item.strip().lower() for item in sources.split(",") if item.strip()]
        elif isinstance(sources, list):
            selected_sources = [str(item).strip().lower() for item in sources if str(item).strip()]
        else:
            selected_sources = list(DEFAULT_SOURCES)
        return {
            "target": target["value"],
            "target_type": target["type"],
            "domain": target["value"] if target["type"] == "domain" else "",
            "ip": target["value"] if target["type"] == "ip" else "",
            "sources": selected_sources,
            "max_results": max(1, min(int(raw_input.get("max_results", 200)), 1000)),
            "oneforall_path": clean_string(raw_input.get("oneforall_path")) or os.getenv("ONEFORALL_PATH"),
            "ksubdomain_path": clean_string(raw_input.get("ksubdomain_path")) or os.getenv("KSUBDOMAIN_PATH"),
            "ksubdomain": normalize_ksubdomain_config(raw_input.get("ksubdomain")),
            "platforms": normalize_platform_config(raw_input.get("platforms")),
        }

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        target = tool_input["target"]
        target_type = tool_input["target_type"]
        domain = tool_input.get("domain", "")
        ip = tool_input.get("ip", "")
        max_results = int(tool_input["max_results"])
        all_assets: list[dict[str, Any]] = []
        observations: list[dict[str, Any]] = []
        source_results = []

        ksubdomain_requested = "ksubdomain" in tool_input["sources"]
        collection_sources = [source for source in tool_input["sources"] if source != "ksubdomain"]

        for source in collection_sources:
            if target_type == "ip" and source in {"crtsh", "oneforall", "ksubdomain"}:
                result = SourceResult(source, [], f"{source} 只适用于域名目标，IP 目标已跳过。", skipped=True)
            elif target_type == "ip" and source == "reverse_dns":
                result = query_reverse_dns(ip)
            elif source == "crtsh":
                result = query_crtsh(domain, max_results)
            elif source == "oneforall":
                result = query_oneforall(domain, tool_input.get("oneforall_path"), context, max_results)
            elif source in PLATFORM_ENV:
                result = query_mapping_platform(source, target, target_type, tool_input["platforms"].get(source, {}), max_results)
            else:
                result = SourceResult(source, [], f"未知资产来源：{source}", skipped=True)
            source_results.append(result.to_observation())
            all_assets.extend(result.assets)

        deduped_assets = dedupe_assets(all_assets, max_results)
        if ksubdomain_requested:
            if target_type == "ip":
                verify_result = SourceResult("ksubdomain", [], "ksubdomain 只适用于域名目标，IP 目标已跳过。", skipped=True)
            else:
                verify_result = query_ksubdomain_verify(
                    domain,
                    deduped_assets,
                    tool_input.get("ksubdomain_path"),
                    tool_input.get("ksubdomain", {}),
                    context,
                    max_results,
                )
                deduped_assets = merge_ksubdomain_verified_assets(deduped_assets, verify_result.assets, max_results)
            source_results.append(verify_result.to_observation())
        observations.append(
            {
                "type": "asset_discovery_summary",
                "value": {
                    "domain": domain,
                    "target": target,
                    "target_type": target_type,
                    "sources": source_results,
                    "asset_count": len(deduped_assets),
                },
                "confidence": 0.9,
            }
        )
        stdout = "\n".join(asset["host"] for asset in deduped_assets if asset.get("host"))
        return ToolResult.ok(
            output={"assets": deduped_assets, "observations": observations},
            stdout=stdout,
        )


class SourceResult:
    def __init__(
        self,
        source: str,
        assets: list[dict[str, Any]],
        message: str | None = None,
        skipped: bool = False,
    ) -> None:
        self.source = source
        self.assets = assets
        self.message = message
        self.skipped = skipped

    def to_observation(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "count": len(self.assets),
            "skipped": self.skipped,
            "message": self.message,
        }


def extract_asset_target(raw_input: dict[str, Any]) -> dict[str, str]:
    raw = str(raw_input.get("domain") or raw_input.get("host") or raw_input.get("url") or raw_input.get("target") or "").strip()
    if not raw:
        raise ValueError("domain, host, url, or target is required.")
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or raw).lower().strip().strip(".")
    if is_ip_address(host):
        return {"type": "ip", "value": host}
    parts = host.split(".")
    if len(parts) > 2 and parts[-2] not in {"com", "net", "org", "gov", "edu", "co"}:
        host = ".".join(parts[-2:])
    elif len(parts) > 3 and parts[-2] in {"com", "net", "org", "gov", "edu", "co"}:
        host = ".".join(parts[-3:])
    if not HOST_PATTERN.match(host):
        raise ValueError(f"Invalid domain: {host}")
    return {"type": "domain", "value": host}


def query_crtsh(domain: str, max_results: int) -> SourceResult:
    url = f"https://crt.sh/?q=%25.{quote(domain)}&output=json"
    try:
        body = http_get(url, timeout_seconds=20)
        rows = json.loads(body)
    except Exception as exc:
        return SourceResult("crtsh", [], f"crt.sh 查询失败：{exc}", skipped=True)
    assets = []
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            for host in split_certificate_names(str(row.get("name_value") or "")):
                if is_related_host(host, domain):
                    assets.append(asset_from_host(host, "crtsh"))
                    if len(assets) >= max_results:
                        return SourceResult("crtsh", assets)
    return SourceResult("crtsh", assets)


def query_oneforall(
    domain: str,
    oneforall_path: str | None,
    context: ToolCallContext,
    max_results: int,
) -> SourceResult:
    script = resolve_oneforall_path(oneforall_path)
    if script is None:
        return SourceResult("oneforall", [], "未找到 OneForAll，已跳过。可设置 ONEFORALL_PATH。", skipped=True)
    output_dir = Path(context.run_dir) / "artifacts" / "oneforall"
    output_dir.mkdir(parents=True, exist_ok=True)
    command = [
        "python",
        str(script),
        "--target",
        domain,
        "run",
        "--format",
        "json",
        "--path",
        str(output_dir),
    ]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
    except Exception as exc:
        return SourceResult("oneforall", [], f"OneForAll 执行失败：{exc}", skipped=True)
    if completed.returncode != 0:
        return SourceResult("oneforall", [], f"OneForAll 返回非零退出码：{completed.stderr[:300]}", skipped=True)
    assets = parse_oneforall_outputs(output_dir, domain, max_results)
    return SourceResult("oneforall", assets)


def query_ksubdomain_verify(
    domain: str,
    candidates: list[dict[str, Any]],
    ksubdomain_path: str | None,
    config: dict[str, Any],
    context: ToolCallContext,
    max_results: int,
) -> SourceResult:
    if not bool(config.get("enabled", True)):
        return SourceResult("ksubdomain", [], "ksubdomain 已禁用，跳过 DNS 验证。", skipped=True)
    if str(config.get("mode") or "verify").lower() != "verify":
        return SourceResult("ksubdomain", [], "当前仅支持 ksubdomain verify 模式，跳过。", skipped=True)
    limited_candidates = [
        str(asset.get("host") or "").lower().strip(".")
        for asset in candidates
        if is_related_host(str(asset.get("host") or ""), domain)
    ]
    limited_candidates = sorted(set(limited_candidates))[: int(config.get("max_verify", max_results))]
    if not limited_candidates:
        return SourceResult("ksubdomain", [], "没有可供 ksubdomain 验证的候选子域名。", skipped=True)
    executable = resolve_ksubdomain_path(ksubdomain_path)
    if executable is None:
        return SourceResult("ksubdomain", [], "未找到 ksubdomain，已跳过。可设置 KSUBDOMAIN_PATH。", skipped=True)

    output_dir = Path(context.run_dir) / "artifacts" / "ksubdomain"
    output_dir.mkdir(parents=True, exist_ok=True)
    input_path = output_dir / f"{domain}.hosts.txt"
    input_path.write_text("\n".join(limited_candidates) + "\n", encoding="utf-8")
    command = build_ksubdomain_command(executable, input_path, config)
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=int(config.get("timeout_seconds", 60)),
            check=False,
        )
    except Exception as exc:
        return SourceResult("ksubdomain", [], f"ksubdomain 执行失败：{exc}", skipped=True)
    if completed.returncode != 0:
        return SourceResult("ksubdomain", [], f"ksubdomain 返回非零退出码：{completed.stderr[:300]}", skipped=True)
    assets = parse_ksubdomain_output(completed.stdout, domain, max_results)
    return SourceResult("ksubdomain", assets)


def query_reverse_dns(ip: str) -> SourceResult:
    try:
        host, _, aliases = socket.gethostbyaddr(ip)
    except (socket.herror, socket.gaierror, OSError) as exc:
        return SourceResult("reverse_dns", [], f"反向 DNS 无结果：{exc}", skipped=True)
    hosts = [host, *aliases]
    assets = [
        asset_from_host(item.lower().strip("."), "reverse_dns", ip=ip)
        for item in hosts
        if HOST_PATTERN.match(item.lower().strip("."))
    ]
    return SourceResult("reverse_dns", assets)


def query_mapping_platform(
    source: str,
    target: str,
    target_type: str,
    config: dict[str, Any],
    max_results: int,
) -> SourceResult:
    credentials = collect_platform_credentials(source, config)
    if not credentials:
        return SourceResult(source, [], f"{source} 未配置 API key，已跳过。", skipped=True)
    endpoint = platform_endpoint(source, target, target_type, credentials, max_results)
    if endpoint is None:
        return SourceResult(source, [], f"{source} 适配器已预留，但当前配置不足以安全调用。", skipped=True)
    try:
        body = http_request(endpoint, timeout_seconds=20)
        assets = parse_platform_response(source, body, target, target_type, max_results)
    except Exception as exc:
        return SourceResult(source, [], f"{source} 查询失败：{exc}", skipped=True)
    return SourceResult(source, assets)


def platform_endpoint(
    source: str,
    target: str,
    target_type: str,
    credentials: dict[str, str],
    max_results: int,
) -> dict[str, Any] | None:
    query_text = target if target_type == "ip" else target
    if source == "shodan":
        key = credentials.get("SHODAN_API_KEY")
        if target_type == "ip":
            return {"url": f"https://api.shodan.io/shodan/host/{quote(target)}?key={quote(key or '')}"}
        return {"url": f"https://api.shodan.io/dns/domain/{quote(target)}?key={quote(key or '')}"}
    if source == "zoomeye":
        key = credentials.get("ZOOMEYE_API_KEY")
        return {
            "url": f"https://api.zoomeye.org/{'host' if target_type == 'ip' else 'domain'}/search?q={quote(query_text)}&page=1",
            "headers": {"API-KEY": key or ""},
        }
    if source == "hunter":
        key = credentials.get("HUNTER_API_KEY")
        return {"url": f"https://hunter.qianxin.com/openApi/search?api-key={quote(key or '')}&search={quote(query_text)}&page=1&page_size={min(max_results, 100)}"}
    if source == "fofa":
        email = credentials.get("FOFA_EMAIL")
        key = credentials.get("FOFA_KEY")
        fofa_query = f'ip="{target}"' if target_type == "ip" else f'domain="{target}"'
        query = base64.b64encode(fofa_query.encode("utf-8")).decode("ascii")
        return {
            "url": (
                "https://fofa.info/api/v1/search/all"
                f"?email={quote(email or '')}&key={quote(key or '')}"
                f"&qbase64={quote(query)}&size={min(max_results, 100)}"
            )
        }
    if source == "quake":
        token = credentials.get("QUAKE_TOKEN")
        return {
            "url": "https://quake.360.net/api/v3/search/quake_service",
            "method": "POST",
            "headers": {"X-QuakeToken": token or "", "Content-Type": "application/json"},
            "body": json.dumps({"query": query_text, "size": min(max_results, 100)}),
        }
    configured_url = os.getenv(f"{source.upper()}_API_URL")
    if configured_url:
        return {
            "url": configured_url.replace("{domain}", quote(target)).replace("{target}", quote(target))
        }
    return None


def parse_platform_response(
    source: str,
    body: str,
    target: str,
    target_type: str,
    max_results: int,
) -> list[dict[str, Any]]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        data = body
    if target_type == "ip":
        hosts = extract_host_like_values(data)
        assets = [asset_from_host(host, source, ip=target) for host in sorted(hosts)[:max_results]]
        if not assets:
            assets.append(asset_from_host(target, source, ip=target))
        return assets[:max_results]
    hosts = extract_hosts_from_json(data, target)
    return [asset_from_host(host, source) for host in sorted(hosts)[:max_results]]


def extract_hosts_from_json(value: Any, domain: str) -> set[str]:
    hosts: set[str] = set()
    if isinstance(value, dict):
        for item in value.values():
            hosts.update(extract_hosts_from_json(item, domain))
    elif isinstance(value, list):
        for item in value:
            hosts.update(extract_hosts_from_json(item, domain))
    elif isinstance(value, str):
        for match in re.findall(r"(?i)(?:[a-z0-9-]+\.)+" + re.escape(domain), value):
            host = match.lower().strip(".")
            if is_related_host(host, domain):
                hosts.add(host)
    return hosts


def extract_host_like_values(value: Any) -> set[str]:
    hosts: set[str] = set()
    if isinstance(value, dict):
        for item in value.values():
            hosts.update(extract_host_like_values(item))
    elif isinstance(value, list):
        for item in value:
            hosts.update(extract_host_like_values(item))
    elif isinstance(value, str):
        for match in re.findall(r"(?i)(?:[a-z0-9-]+\.)+[a-z]{2,}", value):
            host = match.lower().strip(".")
            if HOST_PATTERN.match(host):
                hosts.add(host)
    return hosts


def http_get(url: str, headers: dict[str, str] | None = None, timeout_seconds: int = 20) -> str:
    request_headers = {"User-Agent": USER_AGENT}
    request_headers.update(headers or {})
    request = Request(url, headers=request_headers)
    with urlopen(request, timeout=timeout_seconds) as response:
        return response.read(2 * 1024 * 1024).decode("utf-8", errors="replace")


def http_request(endpoint: dict[str, Any], timeout_seconds: int = 20) -> str:
    headers = {"User-Agent": USER_AGENT}
    if isinstance(endpoint.get("headers"), dict):
        headers.update(endpoint["headers"])
    body = endpoint.get("body")
    data = body.encode("utf-8") if isinstance(body, str) else None
    request = Request(
        str(endpoint["url"]),
        data=data,
        headers=headers,
        method=str(endpoint.get("method") or "GET"),
    )
    with urlopen(request, timeout=timeout_seconds) as response:
        return response.read(2 * 1024 * 1024).decode("utf-8", errors="replace")


def split_certificate_names(value: str) -> list[str]:
    hosts = []
    for item in re.split(r"[\s,;]+", value):
        cleaned = item.lower().strip().strip(".")
        if cleaned.startswith("*."):
            cleaned = cleaned[2:]
        if HOST_PATTERN.match(cleaned):
            hosts.append(cleaned)
    return hosts


def parse_oneforall_outputs(output_dir: Path, domain: str, max_results: int) -> list[dict[str, Any]]:
    assets = []
    for path in output_dir.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for host in sorted(extract_hosts_from_json(data, domain)):
            assets.append(asset_from_host(host, "oneforall"))
            if len(assets) >= max_results:
                return assets
    return assets


def resolve_oneforall_path(configured: str | None) -> Path | None:
    candidates = []
    if configured:
        candidates.append(Path(configured))
    candidates.extend(
        [
            Path("D:/ctf/tools/web/OneForAll/oneforall.py"),
            Path("D:/ctf/tools/pentest testing/OneForAll/oneforall.py"),
            Path("D:/ctf/tools/信息收集/OneForAll-0.4.5（子域名）/oneforall.py"),
        ]
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def resolve_ksubdomain_path(configured: str | None) -> Path | None:
    candidates = []
    if configured:
        candidates.append(Path(configured))
    candidates.extend(
        [
            Path("D:/ctf/tools/web/ksubdomain/ksubdomain.exe"),
            Path("D:/ctf/tools/pentest testing/ksubdomain/ksubdomain.exe"),
            Path("D:/ctf/tools/web/ksubdomain/ksubdomain"),
            Path("D:/ctf/tools/信息收集/KSubdomain-v2.4.0-windows-amd64/ksubdomain.exe"),
            Path("D:/ctf/tools/信息收集/KSubdomain-v2.4.0-linux-amd64/ksubdomain"),
        ]
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def build_ksubdomain_command(executable: Path, input_path: Path, config: dict[str, Any]) -> list[str]:
    command = [str(executable), "verify", "-f", str(input_path)]
    resolvers = clean_string(config.get("resolvers"))
    if resolvers:
        command.extend(["-r", resolvers])
    return command


def parse_ksubdomain_output(output: str, domain: str, max_results: int) -> list[dict[str, Any]]:
    assets = []
    for line in output.splitlines():
        host, ip = parse_ksubdomain_line(line, domain)
        if not host:
            continue
        asset = asset_from_host(host, "ksubdomain", ip=ip)
        asset["dns_verified"] = True
        asset["tech"] = {**asset.get("tech", {}), "dns_verified": True}
        assets.append(asset)
        if len(assets) >= max_results:
            break
    return dedupe_assets(assets, max_results)


def parse_ksubdomain_line(line: str, domain: str) -> tuple[str | None, str | None]:
    cleaned = line.strip()
    if not cleaned:
        return None, None
    host_match = re.search(r"(?i)(?:[a-z0-9-]+\.)+" + re.escape(domain), cleaned)
    if not host_match:
        return None, None
    host = host_match.group(0).lower().strip(".")
    if not is_related_host(host, domain):
        return None, None
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", cleaned)
    return host, ip_match.group(0) if ip_match else None


def merge_ksubdomain_verified_assets(
    base_assets: list[dict[str, Any]],
    verified_assets: list[dict[str, Any]],
    max_results: int,
) -> list[dict[str, Any]]:
    verified_by_host = {str(asset.get("host") or "").lower().strip("."): asset for asset in verified_assets}
    merged = []
    seen = set()
    for asset in base_assets:
        host = str(asset.get("host") or "").lower().strip(".")
        if not host or host in seen:
            continue
        seen.add(host)
        verified = verified_by_host.get(host)
        normalized = dict(asset)
        normalized["host"] = host
        normalized["dns_verified"] = bool(verified)
        if verified and verified.get("ip"):
            normalized["ip"] = verified.get("ip")
        tech = normalized.get("tech") if isinstance(normalized.get("tech"), dict) else {}
        normalized["tech"] = {
            **tech,
            "dns_verified": bool(verified),
            "dns_verifier": "ksubdomain" if verified else None,
        }
        if verified:
            source = str(tech.get("discovery_source") or normalized.get("source") or "")
            normalized["tech"]["discovery_source"] = "+".join(item for item in (source, "ksubdomain") if item)
        merged.append(normalized)
        if len(merged) >= max_results:
            return merged
    for host, asset in verified_by_host.items():
        if host in seen:
            continue
        normalized = dict(asset)
        normalized["host"] = host
        normalized["dns_verified"] = True
        merged.append(normalized)
        if len(merged) >= max_results:
            break
    return merged


def normalize_ksubdomain_config(value: Any) -> dict[str, Any]:
    config = value if isinstance(value, dict) else {}
    return {
        "enabled": bool(config.get("enabled", True)),
        "mode": str(config.get("mode") or "verify").lower(),
        "resolvers": clean_string(config.get("resolvers")) or "",
        "timeout_seconds": max(5, min(int(config.get("timeout_seconds", 60)), 300)),
        "max_verify": max(1, min(int(config.get("max_verify", 1000)), 5000)),
    }


def normalize_platform_config(value: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(value, dict):
        return {}
    return {str(key).lower(): item for key, item in value.items() if isinstance(item, dict)}


def collect_platform_credentials(source: str, config: dict[str, Any]) -> dict[str, str]:
    credentials = {}
    for key in PLATFORM_ENV[source]:
        value = clean_string(config.get(key.lower())) or clean_string(config.get(key)) or os.getenv(key)
        if value:
            credentials[key] = value
    return credentials


def asset_from_host(host: str, source: str, ip: str | None = None) -> dict[str, Any]:
    is_ip = is_ip_address(host)
    return {
        "host": host,
        "ip": ip or (host if is_ip else None),
        "scheme": "https",
        "service": "unknown",
        "url": f"https://{host}" if not is_ip else f"https://{host}",
        "tech": {"discovery_source": source},
    }


def dedupe_assets(assets: list[dict[str, Any]], max_results: int) -> list[dict[str, Any]]:
    deduped = []
    seen = set()
    for asset in assets:
        host = str(asset.get("host") or "").lower().strip(".")
        if not host or host in seen:
            continue
        seen.add(host)
        normalized = dict(asset)
        normalized["host"] = host
        deduped.append(normalized)
        if len(deduped) >= max_results:
            break
    return deduped


def is_related_host(host: str, domain: str) -> bool:
    host = host.lower().strip(".")
    domain = domain.lower().strip(".")
    return host == domain or host.endswith(f".{domain}")


def is_ip_address(value: str) -> bool:
    try:
        socket.inet_aton(value)
    except OSError:
        return False
    return value.count(".") == 3


def clean_string(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
