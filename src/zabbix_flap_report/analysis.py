"""Pure analysis and report rendering functions (no network or file IO)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import json
from statistics import median
from typing import Any

SEVERITY_LABELS = {0: "Not classified", 1: "Information", 2: "Warning", 3: "Average", 4: "High", 5: "Disaster"}
FLAP_SUGGESTION = "建议配置 recovery expression 迟滞（hysteresis）或使用 avg()/min() 时间窗口函数以减少抖动。"


def _fmt_ts(ts: int | float | None) -> str | None:
    return None if ts is None else datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def redact_host_names(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Replace distinct host names with deterministic aliases (host-1, host-2, ...)."""
    mapping: dict[str, str] = {}
    out: list[dict[str, Any]] = []
    for item in items:
        host = str(item["host"])
        if host not in mapping:
            mapping[host] = f"host-{len(mapping) + 1}"
        out.append({**item, "host": mapping[host]})
    return out


def analyze_events(
    events: list[dict[str, Any]],
    *,
    days: int = 7,
    min_count: int = 3,
    max_median_minutes: float = 30.0,
    redact_hosts: bool = False,
    window_from: int | None = None,
    window_to: int | None = None,
) -> dict[str, Any]:
    """Group normalized events by trigger_id, compute stats, and detect flapping."""
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    all_starts: list[float] = []
    for ev in events:
        grouped[str(ev["trigger_id"])].append(ev)
        all_starts.append(float(ev["started_at"]))

    items: list[dict[str, Any]] = []
    for tid, group in grouped.items():
        ordered = sorted(group, key=lambda e: float(e["started_at"]))
        starts = [float(e["started_at"]) for e in ordered]
        durations = [
            max(0.0, (float(e["recovered_at"]) - float(e["started_at"])) / 60.0)
            for e in ordered
            if e.get("recovered_at") is not None
        ]
        intervals = [
            max(0.0, (starts[i] - starts[i - 1]) / 60.0) for i in range(1, len(starts))
        ]
        count = len(ordered)
        median_raw = median(durations) if durations else None
        median_min = round(median_raw, 1) if median_raw is not None else None
        severity = max(int(e.get("severity", 0)) for e in ordered)
        is_flapping = count >= min_count and median_raw is not None and median_raw <= max_median_minutes
        latest = ordered[-1]
        items.append({
            "trigger_id": tid,
            "host": str(latest.get("host") or "unknown"),
            "name": str(latest.get("name") or f"Trigger {tid}"),
            "severity": severity,
            "severity_label": SEVERITY_LABELS.get(severity, str(severity)),
            "count": count,
            "recovered_count": len(durations),
            "median_duration_minutes": median_min,
            "total_duration_minutes": round(sum(durations), 1),
            "min_interval_minutes": round(min(intervals), 1) if intervals else None,
            "first_seen": _fmt_ts(starts[0]),
            "last_seen": _fmt_ts(starts[-1]),
            "is_flapping": is_flapping,
            "suggestion": FLAP_SUGGESTION if is_flapping else None,
        })

    items.sort(
        key=lambda x: (-x["count"], float("inf") if x["median_duration_minutes"] is None else x["median_duration_minutes"], x["trigger_id"])
    )
    if redact_hosts:
        items = redact_host_names(items)

    start_ts = window_from if window_from is not None else (min(all_starts) if all_starts else None)
    end_ts = window_to if window_to is not None else (max(all_starts) if all_starts else None)
    return {
        "title": "Zabbix Flapping Alert Report",
        "window": {"days": days, "from": _fmt_ts(start_ts), "to": _fmt_ts(end_ts)},
        "thresholds": {"min_count": min_count, "max_median_minutes": max_median_minutes},
        "summary": {
            "total_events": len(events),
            "total_triggers": len(items),
            "flapping_triggers": sum(1 for item in items if item["is_flapping"]),
        },
        "items": items,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render an analysis report dictionary as Markdown."""
    win, thr, summary, items = report["window"], report["thresholds"], report["summary"], report["items"]
    win_range = f"{win['from']} ~ {win['to']}" if win["from"] and win["to"] else "无事件"
    lines = [
        f"# {report['title']}",
        "",
        f"- **统计区间**：{win_range}（最近 {win['days']} 天，抖动阈值：次数 >= {thr['min_count']} 且中位时长 <= {thr['max_median_minutes']} 分钟）",
        f"- **汇总**：共 {summary['total_events']} 条告警事件，涉及 {summary['total_triggers']} 个触发器，识别出 **{summary['flapping_triggers']}** 个抖动告警。",
        "",
    ]
    if not items:
        return "\n".join(lines + ["指定时间窗口内未发现告警事件。"]) + "\n"

    lines += ["| 主机 | 告警 | 严重程度 | 次数 | 中位时长(分钟) | 是否抖动 |", "| --- | --- | --- | ---: | ---: | :---: |"]
    for item in items:
        med = f"{item['median_duration_minutes']:.1f}" if item["median_duration_minutes"] is not None else "未恢复"
        lines.append(
            f"| {_md_escape(item['host'])} | {_md_escape(item['name'])} | {item['severity_label']} "
            f"| {item['count']} | {med} | {'是' if item['is_flapping'] else '否'} |"
        )

    flapping = [item for item in items if item["is_flapping"]]
    if flapping:
        lines += ["", "## 调优建议", ""]
        for item in flapping:
            gap = f"{item['min_interval_minutes']:.1f} 分钟" if item["min_interval_minutes"] is not None else "-"
            lines.append(
                f"- **{_md_escape(item['host'])} / {_md_escape(item['name'])}**"
                f"（{item['count']} 次，已恢复 {item['recovered_count']} 次，"
                f"中位时长 {item['median_duration_minutes']:.1f} 分钟，"
                f"总时长 {item['total_duration_minutes']:.1f} 分钟，"
                f"最短间隔 {gap}）：{item['suggestion']}"
            )
    return "\n".join(lines) + "\n"


def render_json(report: dict[str, Any]) -> str:
    """Render an analysis report dictionary as formatted JSON."""
    return json.dumps(report, ensure_ascii=False, indent=2) + "\n"
