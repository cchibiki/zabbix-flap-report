# zabbix-flap-report

只读分析 Zabbix 最近 N 天的问题事件，识别反复触发又快速恢复的“抖动告警”，输出 Markdown 或 JSON 报告以辅助优先调整触发器阈值。

## 安装

需要 Python 3.10+，运行时仅依赖 `requests`：

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -e . pytest
```

安装完成后可直接使用 `zabbix-flap-report` 或 `python -m zabbix_flap_report.cli` 运行，并执行 `pytest` 运行测试。

## 快速体验（安装后一行命令跑 Demo）

```bash
python -m zabbix_flap_report.cli --demo
```

支持导出 JSON 或脱敏主机名：

```bash
python -m zabbix_flap_report.cli --demo --format json
python -m zabbix_flap_report.cli --demo --redact-hosts
python -m zabbix_flap_report.cli --demo --output report.md
```

## 实时模式（连接 Zabbix 7.0 API）

> **安全提示**：本工具为**纯只读**分析工具（仅调用 `event.get` 与 `trigger.get`），不会修改任何 Zabbix 配置。生产环境请务必为本工具创建并仅使用**只读权限的 Zabbix API Token**，且不要将 Token 提交到代码仓库。

通过环境变量配置 Zabbix 地址与 API Token（使用 HTTP `Authorization: Bearer <token>` 请求头，超时 10 秒）：

| 环境变量 | 必填 | 说明 |
| --- | --- | --- |
| `ZABBIX_URL` | 是 | Zabbix 前端基础 URL，例如 `https://zabbix.example.com`（自动拼接 `/api_jsonrpc.php`） |
| `ZABBIX_TOKEN` | 是 | 具备只读权限的 Zabbix API Token |

示例（Linux / macOS）：

```bash
export ZABBIX_URL="https://zabbix.example.com"
export ZABBIX_TOKEN="<your-readonly-api-token>"
zabbix-flap-report --days 7 --min-count 3 --max-median-minutes 30
```

示例（Windows PowerShell）：

```powershell
$env:ZABBIX_URL = "https://zabbix.example.com"
$env:ZABBIX_TOKEN = "<your-readonly-api-token>"
zabbix-flap-report --days 7 --redact-hosts --format markdown
```

## CLI 参数

- `--demo`：读取内置样例 `examples/events.json`，无需连接 Zabbix
- `--days N`：统计最近 N 天（默认 `7`）
- `--min-count N`：抖动判定最少触发次数（默认 `3`）
- `--max-median-minutes M`：抖动判定最大中位恢复时长（分钟，默认 `30`）
- `--format markdown|json`：输出格式（默认 `markdown`）
- `--output PATH`：可选，将报告写入指定文件
- `--redact-hosts`：将主机名替换为 `host-1`、`host-2`…

## JSON 输出字段说明

`--format json` 输出顶层对象包含：

- `title`：报告标题
- `window`：`days`、`from`、`to`（UTC ISO-8601 时间）
- `thresholds`：`min_count`、`max_median_minutes`
- `summary`：`total_events`、`total_triggers`、`flapping_triggers`
- `items`：按触发次数降序、中位时长升序排列的触发器统计数组，每项含：
  `trigger_id`、`host`、`name`、`severity`、`severity_label`、`count`、`recovered_count`、`median_duration_minutes`、`total_duration_minutes`、`min_interval_minutes`、`first_seen`、`last_seen`、`is_flapping`、`suggestion`

## 示例输出（Demo）

```markdown
# Zabbix Flapping Alert Report

- **统计区间**：2026-12-11T02:00:00Z ~ 2026-12-14T01:00:00Z（最近 7 天，抖动阈值：次数 >= 3 且中位时长 <= 30.0 分钟）
- **汇总**：共 14 条告警事件，涉及 5 个触发器，识别出 **2** 个抖动告警。

| 主机 | 告警 | 严重程度 | 次数 | 中位时长(分钟) | 是否抖动 |
| --- | --- | --- | ---: | ---: | :---: |
| web-01 | High CPU utilization (>85%) | Average | 6 | 5.0 | 是 |
| api-02 | HTTP 5xx error rate spike | High | 5 | 3.0 | 是 |
| worker-01 | Queue worker restart detected | Warning | 1 | 12.0 | 否 |
| db-01 | PostgreSQL replication lag > 60s | High | 1 | 270.0 | 否 |
| cache-01 | Redis memory usage > 90% | High | 1 | 未恢复 | 否 |

## 调优建议

- **web-01 / High CPU utilization (>85%)**（6 次，已恢复 6 次，中位时长 5.0 分钟，总时长 31.0 分钟，最短间隔 300.0 分钟）：建议配置 recovery expression 迟滞（hysteresis）或使用 avg()/min() 时间窗口函数以减少抖动。
- **api-02 / HTTP 5xx error rate spike**（5 次，已恢复 5 次，中位时长 3.0 分钟，总时长 17.0 分钟，最短间隔 720.0 分钟）：建议配置 recovery expression 迟滞（hysteresis）或使用 avg()/min() 时间窗口函数以减少抖动。
```
