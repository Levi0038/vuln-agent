from __future__ import annotations

import re
from dataclasses import dataclass
from email.message import Message
from http.client import HTTPResponse
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen


USER_AGENT = "vuln-agent/0.1 authorized-security-recon"
REDIRECT_CODES = {301, 302, 303, 307, 308}


@dataclass(frozen=True)
class HttpSnapshot:
    url: str
    status_code: int
    headers: dict[str, str]
    body: str


@dataclass(frozen=True)
class VerificationResult:
    status: str | None
    note: str


def verify_finding(finding: dict[str, Any], timeout_seconds: int = 10) -> VerificationResult:
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    url = str(finding.get("url") or evidence.get("url") or evidence.get("matched_at") or "")
    if not url:
        return VerificationResult(None, "no URL available for verification")

    try:
        if "location" in evidence:
            snapshot = fetch_snapshot(url, timeout_seconds, follow_redirects=False)
            location = snapshot.headers.get("location", "")
            expected = str(evidence.get("location", ""))
            if snapshot.status_code in REDIRECT_CODES and expected and expected in location:
                return VerificationResult("confirmed", "redirect location reproduced")
            return VerificationResult("false_positive", "redirect evidence was not reproduced")

        headers = {}
        if "access-control-allow-origin" in evidence:
            headers["Origin"] = "https://evil.example"
        snapshot = fetch_snapshot(url, timeout_seconds, headers=headers)
    except (ConnectionError, TimeoutError):
        return VerificationResult("probable", "verification request failed")

    if "missing_headers" in evidence:
        missing = [str(item).lower() for item in evidence.get("missing_headers", [])]
        still_missing = [header for header in missing if header not in snapshot.headers]
        if still_missing:
            return VerificationResult("informational", "missing headers reproduced")
        return VerificationResult("false_positive", "previously missing headers are now present")

    if "access-control-allow-origin" in evidence:
        allow_origin = snapshot.headers.get("access-control-allow-origin", "")
        allow_credentials = snapshot.headers.get("access-control-allow-credentials", "")
        if allow_origin == "*" or (
            "evil.example" in allow_origin and allow_credentials.lower() == "true"
        ):
            return VerificationResult("confirmed", "unsafe CORS policy reproduced")
        return VerificationResult("false_positive", "CORS evidence was not reproduced")

    if "patterns" in evidence:
        patterns = [str(item) for item in evidence.get("patterns", [])]
        if any(re.search(pattern, snapshot.body, re.I) for pattern in patterns):
            return VerificationResult("confirmed", "sensitive JavaScript pattern reproduced")
        return VerificationResult("false_positive", "sensitive JavaScript pattern was not reproduced")

    body_contains = [str(item) for item in evidence.get("body_contains", [])]
    if body_contains:
        if all(token in snapshot.body for token in body_contains):
            return VerificationResult("confirmed", "body tokens reproduced")
        return VerificationResult("false_positive", "body tokens were not reproduced")

    body_regex = [str(item) for item in evidence.get("body_regex", [])]
    if body_regex:
        if all(re.search(pattern, snapshot.body, re.I) for pattern in body_regex):
            return VerificationResult("confirmed", "body regex evidence reproduced")
        return VerificationResult("false_positive", "body regex evidence was not reproduced")

    header_evidence = evidence.get("headers")
    if isinstance(header_evidence, dict) and header_evidence:
        for header_name, expected in header_evidence.items():
            actual = snapshot.headers.get(str(header_name).lower(), "")
            if str(expected).lower() not in actual.lower():
                return VerificationResult("false_positive", "header evidence was not reproduced")
        return VerificationResult("confirmed", "header evidence reproduced")

    extracted = [str(item) for item in evidence.get("extracted_results") or []]
    if extracted and any(item and item in snapshot.body for item in extracted):
        return VerificationResult("confirmed", "nuclei extracted evidence reproduced")

    if evidence.get("template_id") and snapshot.status_code not in {404, 410}:
        return VerificationResult("probable", "matched URL is still reachable")

    return VerificationResult(None, "no reproducible evidence condition")


def fetch_snapshot(
    url: str,
    timeout_seconds: int,
    headers: dict[str, str] | None = None,
    follow_redirects: bool = True,
) -> HttpSnapshot:
    request = Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    opener = build_opener(NoRedirectHandler) if not follow_redirects else None
    try:
        response_context = opener.open(request, timeout=timeout_seconds) if opener else urlopen(request, timeout=timeout_seconds)
        with response_context as response:
            assert isinstance(response, HTTPResponse)
            raw_body = response.read(512 * 1024)
            return HttpSnapshot(
                url=url,
                status_code=response.status,
                headers=normalize_headers(response.headers),
                body=decode_body(raw_body, response.headers),
            )
    except HTTPError as exc:
        return HttpSnapshot(
            url=url,
            status_code=exc.code,
            headers=normalize_headers(exc.headers),
            body=decode_body(exc.read(512 * 1024), exc.headers),
        )
    except TimeoutError:
        raise
    except URLError as exc:
        reason = exc.reason if hasattr(exc, "reason") else exc
        raise ConnectionError(str(reason)) from exc


class NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def normalize_headers(headers: Message) -> dict[str, str]:
    return {key.lower(): value for key, value in headers.items()}


def decode_body(raw_body: bytes, headers: Message) -> str:
    charset = headers.get_content_charset() or "utf-8"
    return raw_body.decode(charset, errors="replace")
