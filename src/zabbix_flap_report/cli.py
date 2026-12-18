"""CLI entry point and read-only Zabbix 7.0 JSON-RPC client."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Sequence

import requests

from zabbix_flap_report.analysis import analyze_events, render_json, render_markdown

API_TIMEOUT_SECONDS = 10


class ZabbixAPIError(RuntimeError):
    """Raised when a Zabbix API call fails."""


def _sanitize(text: str, token: str) -> str:
    return text.replace(token, "***") if token else text


def _build_endpoint(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    return cleaned if cleaned.endswith("/api_jsonrpc.php") else f"{cleaned}/api_jsonrpc.php"


def call_zabbix_api(
    base_url: str, token: str, method: str, params: dict[str, Any], req_id: int = 1
) -> Any:
    """Perform a single read-only JSON-RPC call against Zabbix 7.0 API."""
    headers = {"Content-Type": "application/json-rpc", "Authorization": f"Bearer {token}"}
    payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": req_id}
    try:
        resp = requests.post(_build_endpoint(base_url), json=payload, headers=headers, timeout=API_TIMEOUT_SECONDS)
        resp.raise_for_status()
    except requests.Timeout as exc:
        raise ZabbixAPIError(f"Zabbix API 请求超时（{method}，{API_TIMEOUT_SECONDS}s）。") from exc
    except requests.HTTPError as exc:
        status = getattr(exc.response, "status_code", "unknown")
        raise ZabbixAPIError(f"Zabbix API HTTP 错误（{method}）：状态码 {status}。") from exc
    except requests.RequestException as exc:
        raise ZabbixAPIError(f"Zabbix API 网络错误（{method}）：{_sanitize(str(exc), token)}") from exc

    try:
        body = resp.json()
    except ValueError as exc:
        raise ZabbixAPIError(f"Zabbix API 返回了无效 JSON（{method}）。") from exc

    if not isinstance(body, dict):
        raise ZabbixAPIError(f"Zabbix API 响应格式异常（{method}）。")
    if "error" in body:
        err = body["error"]
        detail = f"[{err.get('code', '')}] {err.get('message', 'Unknown API error')}" + (f": {err['data']}" if err.get("data") else "") if isinstance(err, dict) else str(err)
        raise ZabbixAPIError(f"Zabbix API 返回错误（{method}）：{_sanitize(detail, token)}")
    if "result" not in body:
        raise ZabbixAPIError(f"Zabbix API 响应缺少 result 字段（{method}）。")
    return body["result"]


def fetch_zabbix_events(
    base_url: str, token: str, days: int, *, now: int | None = None
) -> tuple[list[dict[str, Any]], int, int]:
    """Fetch recent problem events, recovery timestamps, and host names."""
    window_to = int(time.time()) if now is None else int(now)
    window_from = window_to - days * 86400

    problems = call_zabbix_api(
        base_url,
        token,
        "event.get",
        {
            "output": ["eventid", "objectid", "clock", "name", "severity", "r_eventid"],
            "source": 0,
            "object": 0,
            "value": 1,
            "time_from": window_from,
            "sortfield": "clock",
            "sortorder": "ASC",
        },
        req_id=1,
    )
    if not problems:
        return [], window_from, window_to

    r_eventids = sorted({
        str(e["r_eventid"]) for e in problems if e.get("r_eventid") and str(e["r_eventid"]) != "0"
    })
    recovery_clocks: dict[str, int] = {}
    if r_eventids:
        recoveries = call_zabbix_api(
            base_url, token, "event.get", {"output": ["eventid", "clock"], "eventids": r_eventids}, req_id=2
        )
        recovery_clocks = {str(e["eventid"]): int(e["clock"]) for e in recoveries}

    trigger_ids = sorted({str(e["objectid"]) for e in problems if e.get("objectid")})
    trigger_hosts: dict[str, str] = {}
    trigger_names: dict[str, str] = {}
    if trigger_ids:
        triggers = call_zabbix_api(
            base_url, token, "trigger.get",
            {"output": ["triggerid", "description", "priority"], "triggerids": trigger_ids, "selectHosts": ["hostid", "host", "name"]},
            req_id=3,
        )
        for trig in triggers:
            tid = str(trig["triggerid"])
            hosts = [str(h.get("host") or h.get("name")) for h in trig.get("hosts", []) if h.get("host") or h.get("name")]
            trigger_hosts[tid] = ", ".join(hosts) if hosts else "unknown"
            if trig.get("description"):
                trigger_names[tid] = str(trig["description"])

    normalized = []
    for ev in problems:
        tid = str(ev["objectid"])
        r_id = str(ev.get("r_eventid") or "0")
        normalized.append({
            "trigger_id": tid,
            "host": trigger_hosts.get(tid, "unknown"),
            "name": str(ev.get("name") or trigger_names.get(tid) or f"Trigger {tid}"),
            "severity": int(ev.get("severity", 0)),
            "started_at": int(ev["clock"]),
            "recovered_at": recovery_clocks.get(r_id) if r_id != "0" else None,
        })
    return normalized, window_from, window_to


def _resolve_demo_path() -> Path:
    for path in (
        Path(__file__).resolve().parents[2] / "examples" / "events.json",
        Path.cwd() / "examples" / "events.json",
    ):
        if path.is_file():
            return path
    return Path.cwd() / "examples" / "events.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="zabbix-flap-report", description="Read-only Zabbix flapping alert analyzer.")
    parser.add_argument("--demo", action="store_true", help="Analyze sample data from examples/events.json.")
    parser.add_argument("--days", type=int, default=7, help="Lookback window in days (default: 7).")
    parser.add_argument("--min-count", type=int, default=3, help="Min occurrences for flapping (default: 3).")
    parser.add_argument("--max-median-minutes", type=float, default=30.0, help="Max median duration in min (default: 30).")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format (default: markdown).")
    parser.add_argument("--output", type=str, default=None, help="Optional output file path.")
    parser.add_argument("--redact-hosts", action="store_true", help="Replace host names with host-1, host-2, ...")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.days <= 0 or args.min_count < 1 or args.max_median_minutes <= 0:
        print("Error: --days 必须 > 0，--min-count 必须 >= 1，--max-median-minutes 必须 > 0。", file=sys.stderr)
        return 2

    window_from = window_to = None
    if args.demo:
        demo_path = _resolve_demo_path()
        try:
            events = json.loads(demo_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"Error: 无法读取样例文件 {demo_path}：{exc}", file=sys.stderr)
            return 1
    else:
        url = os.environ.get("ZABBIX_URL", "").strip()
        token = os.environ.get("ZABBIX_TOKEN", "").strip()
        missing = [k for k, v in (("ZABBIX_URL", url), ("ZABBIX_TOKEN", token)) if not v]
        if missing:
            print(f"Error: 缺少必填环境变量：{', '.join(missing)}（或使用 --demo 运行样例模式）。", file=sys.stderr)
            return 2
        try:
            events, window_from, window_to = fetch_zabbix_events(url, token, args.days)
        except ZabbixAPIError as exc:
            print(f"Error: {_sanitize(str(exc), token)}", file=sys.stderr)
            return 1

    report = analyze_events(
        events,
        days=args.days,
        min_count=args.min_count,
        max_median_minutes=args.max_median_minutes,
        redact_hosts=args.redact_hosts,
        window_from=window_from,
        window_to=window_to,
    )
    rendered = render_json(report) if args.format == "json" else render_markdown(report)
    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error: 无法写入输出文件 {args.output}：{exc}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
