"""Tests for zabbix_flap_report analysis logic and CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import requests

from zabbix_flap_report.analysis import (
    FLAP_SUGGESTION,
    analyze_events,
    render_json,
    render_markdown,
)
from zabbix_flap_report.cli import main

SECRET_TOKEN = "super-secret-readonly-token-xyz987"
BASE_TS = 1797000000


def _ev(
    tid: str, host: str, name: str, started: int, dur_min: int | None, sev: int = 3
) -> dict[str, Any]:
    return {
        "trigger_id": tid,
        "host": host,
        "name": name,
        "severity": sev,
        "started_at": started,
        "recovered_at": None if dur_min is None else started + dur_min * 60,
    }


def _mock_resp(payload: dict[str, Any] | None = None, status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    if status_code >= 400:
        resp.raise_for_status.side_effect = requests.HTTPError(f"HTTP {status_code}", response=resp)
    else:
        resp.raise_for_status.return_value = None
    resp.json.return_value = payload or {}
    return resp


def test_flapping_detection_and_stats() -> None:
    events = [
        _ev("1", "web-01", "High CPU", BASE_TS, 4, 3),
        _ev("1", "web-01", "High CPU", BASE_TS + 1800, 6, 3),
        _ev("1", "web-01", "High CPU", BASE_TS + 5400, 2, 4),
        _ev("1", "web-01", "High CPU", BASE_TS + 9000, 8, 3),
    ]
    report = analyze_events(events, min_count=3, max_median_minutes=30)
    assert report["summary"] == {"total_events": 4, "total_triggers": 1, "flapping_triggers": 1}
    item = report["items"][0]
    assert item["is_flapping"] is True
    assert item["count"] == 4 and item["recovered_count"] == 4
    assert item["median_duration_minutes"] == 5.0
    assert item["total_duration_minutes"] == 20.0
    assert item["min_interval_minutes"] == 30.0
    assert item["severity"] == 4 and item["severity_label"] == "High"
    assert item["suggestion"] == FLAP_SUGGESTION


def test_long_outage_not_marked_flapping() -> None:
    events = [
        _ev("2", "db-01", "DB Disk Full", BASE_TS, 120, 5),
        _ev("2", "db-01", "DB Disk Full", BASE_TS + 20000, 180, 5),
        _ev("2", "db-01", "DB Disk Full", BASE_TS + 40000, 240, 5),
    ]
    item = analyze_events(events, min_count=3, max_median_minutes=30)["items"][0]
    assert item["count"] == 3 and item["median_duration_minutes"] == 180.0
    assert item["is_flapping"] is False and item["suggestion"] is None


def test_unrecovered_events_counted_without_duration() -> None:
    events = [
        _ev("3", "cache-01", "Redis OOM", BASE_TS + i * 3600, None, 4) for i in range(3)
    ] + [
        _ev("4", "api-01", "5xx Spike", BASE_TS, 4, 3),
        _ev("4", "api-01", "5xx Spike", BASE_TS + 1200, 6, 3),
        _ev("4", "api-01", "5xx Spike", BASE_TS + 2400, None, 3),
    ]
    by_id = {x["trigger_id"]: x for x in analyze_events(events)["items"]}
    assert by_id["3"]["count"] == 3 and by_id["3"]["recovered_count"] == 0
    assert by_id["3"]["median_duration_minutes"] is None and by_id["3"]["is_flapping"] is False
    assert by_id["4"]["count"] == 3 and by_id["4"]["recovered_count"] == 2
    assert by_id["4"]["median_duration_minutes"] == 5.0 and by_id["4"]["is_flapping"] is True


def test_sorting_count_desc_median_asc() -> None:
    events = (
        [_ev("A", "h1", "A", BASE_TS + i * 3600, 15) for i in range(3)]
        + [_ev("B", "h2", "B", BASE_TS + i * 3600, 5) for i in range(3)]
        + [_ev("C", "h3", "C", BASE_TS + i * 3600, 20) for i in range(4)]
        + [_ev("D", "h4", "D", BASE_TS + i * 3600, None) for i in range(3)]
    )
    order = [x["trigger_id"] for x in analyze_events(events)["items"]]
    assert order == ["C", "B", "A", "D"]


def test_redact_hosts_and_renderers() -> None:
    events = [
        _ev("10", "prod-web-01", "CPU Spike", BASE_TS + i * 600, 4) for i in range(3)
    ] + [
        _ev("11", "prod-db-01", "Slow Query", BASE_TS, 60),
        _ev("12", "prod-web-01", "Mem Spike", BASE_TS, 10),
    ]
    report = analyze_events(events, redact_hosts=True)
    assert [x["host"] for x in report["items"]] == ["host-1", "host-1", "host-2"]

    md = render_markdown(report)
    assert "prod-web-01" not in md and "prod-db-01" not in md
    assert "recovery expression" in md and "avg()/min()" in md

    parsed = json.loads(render_json(report))
    assert parsed["summary"]["flapping_triggers"] == 1
    assert parsed["items"][0]["host"] == "host-1"


def test_cli_demo_json_redact_and_output(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main(["--demo", "--format", "json", "--redact-hosts"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["summary"]["flapping_triggers"] >= 1
    for host in ("web-01", "api-02", "db-01", "cache-01", "worker-01"):
        assert host not in out

    out_file = tmp_path / "report.md"
    assert main(["--demo", "--output", str(out_file)]) == 0
    md_text = out_file.read_text(encoding="utf-8")
    assert "# Zabbix Flapping Alert Report" in md_text and "web-01" in md_text


def test_cli_missing_env_vars(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.delenv("ZABBIX_URL", raising=False)
    monkeypatch.delenv("ZABBIX_TOKEN", raising=False)
    assert main([]) != 0
    err = capsys.readouterr().err
    assert "ZABBIX_URL" in err and "ZABBIX_TOKEN" in err

    monkeypatch.setenv("ZABBIX_URL", "https://zabbix.example.invalid")
    assert main([]) != 0
    err2 = capsys.readouterr().err
    assert "ZABBIX_TOKEN" in err2 and "ZABBIX_URL" not in err2


def test_cli_live_mode_success(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("ZABBIX_URL", "https://zabbix.example.invalid")
    monkeypatch.setenv("ZABBIX_TOKEN", SECRET_TOKEN)
    responses = [
        _mock_resp({
            "jsonrpc": "2.0",
            "id": 1,
            "result": [
                {"eventid": "101", "objectid": "5001", "clock": str(BASE_TS), "name": "High CPU", "severity": "3", "r_eventid": "201"},
                {"eventid": "102", "objectid": "5001", "clock": str(BASE_TS + 1800), "name": "High CPU", "severity": "3", "r_eventid": "202"},
                {"eventid": "103", "objectid": "5001", "clock": str(BASE_TS + 3600), "name": "High CPU", "severity": "3", "r_eventid": "0"},
            ],
        }),
        _mock_resp({
            "jsonrpc": "2.0",
            "id": 2,
            "result": [
                {"eventid": "201", "clock": str(BASE_TS + 300)},
                {"eventid": "202", "clock": str(BASE_TS + 2160)},
            ],
        }),
        _mock_resp({
            "jsonrpc": "2.0",
            "id": 3,
            "result": [
                {"triggerid": "5001", "description": "High CPU", "priority": "3", "hosts": [{"hostid": "9001", "host": "app-01", "name": "App 01"}]}
            ],
        }),
    ]
    with patch("zabbix_flap_report.cli.requests.post", side_effect=responses) as mock_post:
        assert main(["--days", "7", "--format", "json"]) == 0

    assert mock_post.call_count == 3
    first = mock_post.call_args_list[0]
    assert first.args[0] == "https://zabbix.example.invalid/api_jsonrpc.php"
    assert first.kwargs["headers"]["Authorization"] == f"Bearer {SECRET_TOKEN}"
    assert first.kwargs["timeout"] == 10
    assert first.kwargs["json"]["method"] == "event.get"

    out = capsys.readouterr().out
    assert SECRET_TOKEN not in out
    parsed = json.loads(out)
    assert parsed["summary"]["flapping_triggers"] == 1
    item = parsed["items"][0]
    assert item["host"] == "app-01" and item["count"] == 3
    assert item["recovered_count"] == 2 and item["median_duration_minutes"] == 5.5


@pytest.mark.parametrize(
    "side_effect",
    [
        [_mock_resp({"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "Invalid params.", "data": f"Bad token {SECRET_TOKEN}"}})],
        [_mock_resp(status_code=500)],
        requests.Timeout(f"timed out with {SECRET_TOKEN}"),
    ],
    ids=["api_error", "http_500", "timeout"],
)
def test_cli_live_mode_errors_hide_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], side_effect: Any
) -> None:
    monkeypatch.setenv("ZABBIX_URL", "https://zabbix.example.invalid")
    monkeypatch.setenv("ZABBIX_TOKEN", SECRET_TOKEN)
    with patch("zabbix_flap_report.cli.requests.post", side_effect=side_effect):
        assert main(["--days", "7"]) != 0
    cap = capsys.readouterr()
    assert cap.err.strip() != ""
    assert SECRET_TOKEN not in cap.out and SECRET_TOKEN not in cap.err


def test_median_threshold_uses_unrounded_value() -> None:
    # Median is 30.04 minutes: displays as 30.0, but must not count as <= 30.
    events = [
        {
            "trigger_id": "99",
            "host": "edge-01",
            "name": "Edge Case",
            "severity": 3,
            "started_at": BASE_TS + i * 7200,
            "recovered_at": BASE_TS + i * 7200 + 30.04 * 60,
        }
        for i in range(3)
    ]
    item = analyze_events(events, min_count=3, max_median_minutes=30)["items"][0]
    assert item["median_duration_minutes"] == 30.0
    assert item["is_flapping"] is False


def test_cli_output_write_failure_is_reported(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    # Writing to a directory raises OSError; CLI should report it, not traceback.
    assert main(["--demo", "--output", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert "无法写入输出文件" in err
