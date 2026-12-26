# snowguard

**Hardened Snowflake Python connector wrapper (`CVE-2026-15925 >=4.7.1,<5.0.0`), corporate Windows TLS truststore & SSO loopback guard, comment-aware SQL cost/safety analyzer, `$0` DuckDB/SQLite offline twin, and zero-dependency `stdio` MCP server** for VS Code, GitHub Copilot (incl. Gemini 4 Neon), and Claude Code.

---

## Why `snowguard` Exists (2026 GitHub Landscape)

`Snowflake-Labs/mcp` (`302★`) is **officially deprecated** in favor of server-side `CREATE MCP SERVER`, which requires DBA privileges (`ACCOUNTADMIN`) and PAT tokens unavailable to many corporate `externalbrowser` SSO users. Meanwhile, the rest of the ecosystem leaves four practical gaps on locked-down enterprise laptops:

| Project (Stars) | Driver Floor (`CVE-2026-15925`) | Corporate TLS + `NO_PROXY` Loopback | Zero-Secret `connections.toml` | SQL Pruning / Cost Static Guard | PII Redact + `CWE-1236` CSV | `$0` Offline DuckDB Twin | Zero-Dep `stdio` MCP |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `snowflakedb/snowflake-connector-python` (`733★`) | Manual pin (`5.x` breaks Snowpark) | Manual | Partial | — | — | — | — |
| `apache/arrow-adbc` (`645★`) / `connector-x` (`2.6k★`) | N/A (Go/Rust core) | Rigid under MITM proxy | Manual | — | — | — | — |
| `Snowflake-Labs/mcp` (`302★`) | Deprecated | — | — | — | — | — | Archived |
| `isaacwasserman/mcp-snowflake-server` (`185★`) | — | — | Allows `--password` | — | — | — | FastMCP deps |
| `Snowflake-Labs/cocoplus` (`780★`) | Coco-only | — | Coco-only | `PreToolUse` ideas | — | — | Coco-only |
| **`snowguard` (`MIT`)** | **Enforced (`>=4.7.1,<5.0.0`)** | **Yes (`truststore` + `NO_PROXY`)** | **Yes (blocks plaintext)** | **Yes (`SG001`–`SG006`)** | **Yes** | **Yes (DuckDB / SQLite)** | **Yes (`0` req. deps)** |

---

## 30-Second Quickstart

Core `snowguard` (CLI, SQL lexer/guard, redaction, `preToolUse` hook, SQLite twin, and `stdio` MCP server) has **zero mandatory third-party dependencies** on Python `3.11+`:

```bash
# Core (zero deps, stdlib only)
pip install snowguard

# Corporate Windows laptop + live Snowflake driver (pinned >=4.7.1,<5.0.0 for Snowpark parity)
pip install "snowguard[snowflake]"

# Local DuckDB + PyArrow offline twin
pip install "snowguard[twin]"

# Run everything from source
pip install -e ".[all,dev]"
```

Try it immediately with **$0 Snowflake credits**:

```bash
snowguard demo
snowguard doctor --json
snowguard check-sql "SELECT * FROM FACT_ORDERS f JOIN STG_SHIPMENTS s ON f.ORDER_ID = s.ORDER_ID WHERE YEAR(f.ORDER_DATE) = 2026" --strict
snowguard query --twin "SELECT CUSTOMER_ID, CONTACT_EMAIL, ACCOUNT_IBAN FROM DIM_CUSTOMERS"
```

---

## Python API (`GuardedSnowflakeClient`)

```python
from snowguard import GuardPolicy, GuardedSnowflakeClient

# 1. Live Snowflake SSO (enforces >=4.7.1, truststore OS root CA, NO_PROXY loopback, Arrow fetch)
with GuardedSnowflakeClient(profile="work_ro", policy=GuardPolicy(max_rows=100)) as client:
    result = client.query("SELECT ORDER_ID, REVENUE_EUR FROM FACT_ORDERS")
    print(result.to_markdown_table())
    safe_csv = result.to_safe_csv()  # CWE-1236 formula-neutralized

# 2. $0 Offline DuckDB/SQLite Twin (synthetic enterprise tables or mount local .parquet/.csv folder)
with GuardedSnowflakeClient(twin=True) as twin:
    res = twin.query("SELECT CUSTOMER_ID, CONTACT_EMAIL, ACCOUNT_IBAN FROM DIM_CUSTOMERS")
    # CONTACT_EMAIL and ACCOUNT_IBAN auto-redacted to "[REDACTED_PII]"
    arrow_table = res.to_arrow()
```

---

## VS Code × Gemini 4 Neon / Copilot / Claude Code Setup

Copy ready-made configs from [`examples/vscode-gemini-neon/`](examples/vscode-gemini-neon/):

- **`connections.toml.example`** → `%USERPROFILE%\.snowflake\connections.toml` (top-level `[work_ro]` / `[work_dev]`, **never** `[connections.work_ro]`).
- **`mcp.json`** → `.vscode/mcp.json` (uses VS Code's top-level `"servers"` schema with `snowguard-ro`, `$0` `snowguard-twin`, and optional `snowflake-managed-http` using `${input:snowflakePat}`).
- **`snowguard-hooks.json`** → `.github/hooks/snowguard-hooks.json` (blocks edits to `connections.toml` / `.env` / `*.p8` / `*.pem` and shell commands containing `--password`, `insecure_mode`, `disable_ocsp_checks`, `verify=False`, `DROP`, or `TRUNCATE`).

For Claude Code hooks, run `snowguard hook --format claude` (emits exit `2` + stderr policy violation).

---

## MCP Tools Exposed (All Read-Only, `readOnlyHint: true`)

| Tool | Purpose |
| :--- | :--- |
| `snowflake_list_objects` | Lists databases/schemas/tables with policy substring exclusions (`SNOWFLAKE`, `INFORMATION_SCHEMA`, `TEMP`) |
| `snowflake_describe_table` | Returns column metadata with `pii_redacted: true/false` annotations |
| `snowflake_check_sql` | Runs local static Snowflake SQL analysis (`SG001`–`SG006`) at `$0` credit cost |
| `snowflake_read_query` | Enforces read-only, anti-stacking, auto-`LIMIT`, byte cap, strict JSON, and PII redaction |
| `snowflake_doctor` | Reports `CVE-2026-15925` compliance, active driver version, `NO_PROXY`, and backend |
| `snowflake_append_insight` | Appends findings to session resource `memo://snowguard/insights` |

---

## Static Snowflake SQL Rules (`SG001`–`SG006`)

| Rule | Severity | What It Catches |
| :--- | :---: | :--- |
| **`SG001`** | `HIGH` | Pruning killers in `WHERE` / `ON` (`YEAR()`, `TO_DATE()`, `DATE_TRUNC()`, `CAST()`, `::`, `COALESCE()`) |
| **`SG002`** | `MEDIUM` | Outer `SELECT *` scanning unused columnar micro-partitions |
| **`SG003`** | `HIGH` | `CROSS JOIN`, missing `ON`/`USING`, `ON 1=1`, or `STG_*`/`RAW_*`/`*_HIST` joins without `QUALIFY` dedup |
| **`SG004`** | `HIGH` | `NOT IN (SELECT ...)` NULL-trap anti-join |
| **`SG005`** | `MEDIUM` | Bare `UNION` triggering full global sort/hash spill |
| **`SG006`** | `MEDIUM` | Exact `COUNT(DISTINCT ...)` spill risk on high-cardinality columns |

---

## Hard Security Guarantees

- **Blocks `CVE-2026-15925` drivers** (`3.17.4–3.18.0`, `4.0.0–4.7.0`, and `<3.18.1`) at runtime and flags `5.x` + `snowpark-python` conflicts.
- **Scans stale wheels/envs** (`snowguard doctor`) so corporate endpoint scanners clear dormant `.venv` / Conda / cache alerts.
- **Never bypasses TLS:** rejects `insecure_mode`, `disable_ocsp_checks`, and `verify=False`; injects OS root certificates via `truststore` and adds `localhost,127.0.0.1` to `NO_PROXY`.
- **Zero plaintext secrets:** rejects `--password` CLI flags, `password`/`passcode`/`token` keys inside `connections.toml`, and nested `[connections.<name>]` syntax mistakes.
- **Strict policy parser:** comment- and string-aware lexer stops semicolon stacking, CTE mutation smuggling (`WITH d AS (DELETE ...)`), and catastrophic `DROP`/`TRUNCATE`/`GRANT`/`REVOKE`/`PUT`/`GET`/`REMOVE`/`UNDROP`/`ALTER ACCOUNT` even when `allow_write=True`.

---

## Development & CI

```bash
make check   # ruff check + clean-room & <400-line audit + pytest
make demo    # $0 offline SQL analyzer + PII-redacted Twin demo
```

MIT License — see [`LICENSE`](LICENSE).
