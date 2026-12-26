<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="snowguard" width="440">
  </picture>
</p>

Python wrapper for `snowflake-connector-python` with CVE-2026-15925 version checks, OS TLS truststore integration, `NO_PROXY` loopback handling, static SQL analysis, PII redaction, a local DuckDB/SQLite test backend, and a stdlib `stdio`/HTTP MCP server.

Core functionality requires Python 3.11+ and the Python standard library only.

## Installation

```bash
# Core (stdlib only: CLI, SQL analyzer/policy, redaction, SQLite backend, MCP server, IDE hooks)
pip install snowguard

# Live Snowflake driver (pinned >=4.7.1,<5.0.0 for Snowpark/CLI compatibility)
pip install "snowguard[snowflake]"

# Local DuckDB + PyArrow backend
pip install "snowguard[twin]"

# Install from a pinned release archive on Windows without git.exe
pip install "snowguard[snowflake,twin] @ https://github.com/DKAnord/snowguard/archive/refs/tags/v0.4.0.zip"
```

### Corporate Windows Proxy Setup

For PyPI/HTTPS inspection proxies (Zscaler, Netskope, etc.), trust the Windows Enterprise Root Store instead of disabling certificate verification:

```powershell
[Environment]::SetEnvironmentVariable("UV_NATIVE_TLS", "true", "User")
# Only needed if installing via git+https:// instead of the release .zip archive:
git config --global http.sslBackend schannel
```

## Quickstart

```bash
# List configured Snowflake profiles (metadata only; supports connections.toml and config.toml)
snowguard profiles --json

# Check installed snowflake-connector-python packages, TLS truststore, and proxy config
snowguard doctor --json

# Run the offline sample demo (synthetic ORDERS / CUSTOMERS / STG_ORDER_EVENTS tables)
snowguard demo

# Generate compact Markdown schema metadata with [PII] and [STAGING] markers
snowguard schema-pack --twin

# Filter and rank tables/columns by keywords (table +3, column +1, comment +1)
snowguard schema-pack --twin --search "customer email"

# Static SQL checks (SG001-SG006) without connecting to Snowflake
snowguard check-sql "SELECT * FROM ORDERS o JOIN STG_ORDER_EVENTS s ON o.ORDER_ID = s.ORDER_ID WHERE YEAR(o.ORDER_DATE) = 2026" --strict

# Compile-time cost preflight (EXPLAIN USING JSON on live Snowflake; EXPLAIN on local backend)
snowguard explain --twin --strict "SELECT ORDER_ID FROM ORDERS WHERE YEAR(ORDER_DATE) = 2026"

# Export a bounded, PII-redacted dataset to a local Parquet/CSV directory for offline tests
snowguard snapshot CUSTOMERS --twin --out .snowguard/twin

# Query with optional TTL cache (.snowguard/cache/, 0600 on POSIX), file/stdin input, and Excel-safe CSV
snowguard query --twin --cache-ttl 300 "SELECT CUSTOMER_ID, CONTACT_EMAIL, PHONE_NUMBER FROM CUSTOMERS"
snowguard query query.sql --twin --format csv --excel-bom --out customers.csv
```

## Python API

```python
from snowguard import GuardPolicy, GuardedSnowflakeClient

# Live Snowflake connection via ~/.snowflake/connections.toml
policy = GuardPolicy(max_rows=100, redact_pii=True, audit_log_path=None)
with GuardedSnowflakeClient(profile="readonly", policy=policy) as client:
    result = client.query("SELECT ORDER_ID, AMOUNT FROM ORDERS")
    print(result.to_markdown_table())
    csv_text = result.to_safe_csv()  # formula-prefix neutralized (CWE-1236)

# Local DuckDB (or SQLite fallback) backend
with GuardedSnowflakeClient(twin=True) as local:
    res = local.query("SELECT CUSTOMER_ID, CONTACT_EMAIL, PHONE_NUMBER AS P FROM CUSTOMERS")
    # Both CONTACT_EMAIL and aliased P are replaced with "[REDACTED_PII]"
    table = res.to_arrow()
```

`ConnectionProfile.to_connect_params()` sets default Snowflake session parameters on every connection: `STATEMENT_TIMEOUT_IN_SECONDS=30`, `ABORT_DETACHED_QUERY=True`, and `QUERY_TAG="snowguard:<profile>"`. All three are configurable in `connections.toml`.

## IDE Setup (Claude Code and VS Code)

```bash
snowguard init --target all --profile readonly
```

`init` merges managed blocks idempotently without overwriting existing repository rules, permissions, or MCP servers:

- **Claude Code:** updates `CLAUDE.md`, `.claude/skills/snowflake-safe-query/SKILL.md`, `.claude/settings.json` (`enabledMcpjsonServers`, standalone `Bash(snowguard ...)` allow rules, `PreToolUse` hook covering `Bash|Read|Edit|Write|MultiEdit`), and root `.mcp.json` (`mcpServers` schema). If MCP is unavailable or skipped at the trust prompt, the skill directs Claude Code to run `snowguard` via `Bash`.
- **VS Code:** updates `.vscode/mcp.json` (`servers` schema), `.github/hooks/snowguard-hooks.json`, and `.github/copilot-instructions.md`.
- **Runner resolution:** `--runner auto` uses `uv run snowguard` when `uv.lock` exists in the repository root, or `snowguard` otherwise (`--runner uv|python|snowguard` overrides).
- **Single server default:** registers only `snowguard-ro`; pass `--with-twin` to also register `snowguard-twin`.

Standalone config templates are also available under [`examples/ide-configs/`](examples/ide-configs/).

## Direct MCP Usage (`stdio` and Local HTTP)

Register `snowguard` directly as a read-only MCP server without extra MCP framework dependencies:

```bash
# Claude Code (user-scoped, skips per-repo .mcp.json approval prompts)
claude mcp add --transport stdio --scope user snowguard-ro -- snowguard mcp --profile readonly --max-rows 100

# Local Streamable HTTP MCP (loopback-only by default; Bearer token required off-loopback)
SNOWGUARD_MCP_TOKEN="replace-with-random-token" snowguard mcp --transport http --host 127.0.0.1 --port 8765 --profile readonly
```

```json
{
  "servers": {
    "snowguard-ro": {
      "type": "stdio",
      "command": "snowguard",
      "args": ["mcp", "--profile", "readonly", "--max-rows", "100"]
    }
  }
}
```

During `stdio` MCP sessions, `snowguard` redirects library `stdout` (such as `externalbrowser` SSO prompts) to `stderr`, defers `connections.toml` loading until the first live Snowflake tool call, and negotiates MCP protocol versions `2024-11-05`, `2025-03-26`, and `2025-06-18`.

## MCP Tools (Read-Only)

All 8 tools advertise `readOnlyHint: true` and `destructiveHint: false`:

| Tool | Description |
| :--- | :--- |
| `snowflake_list_objects` | Lists databases, schemas, tables, views, or native `semantic_views` with exclusion filtering. |
| `snowflake_describe_table` | Describes a table or Snowflake Semantic View (`object_kind="semantic_view"`) with `pii_redacted` flags. |
| `snowflake_schema_pack` | Compact Markdown schema digest (single `SHOW COLUMNS` call) with optional keyword `search` ranking and column comments. |
| `snowflake_check_sql` | Runs static rules `SG001`-`SG006` locally. |
| `snowflake_explain_query` | Runs `EXPLAIN USING JSON` (live) or `EXPLAIN` (local) with partition and byte warnings. |
| `snowflake_read_query` | Enforces read-only policy, auto-`LIMIT`, byte cap, strict JSON, and PII redaction. |
| `snowflake_doctor` | Reports CVE-2026-15925 driver status, `NO_PROXY`, and backend info. |
| `snowflake_append_insight` | Appends a note to session resource `memo://snowguard/insights`. |

## Static SQL Rules

| Rule | Severity | Condition |
| :--- | :---: | :--- |
| `SG001` | `HIGH` | Pruning-preventing function or cast (`YEAR()`, `TO_DATE()`, `DATE_TRUNC()`, `CAST()`, `::`, `COALESCE()`) on a column in `WHERE` or `ON`. |
| `SG002` | `MEDIUM` | Outer `SELECT *` on columnar storage (exempts `FROM SEMANTIC_VIEW(...)`). |
| `SG003` | `HIGH` | `CROSS JOIN`, `JOIN` without `ON`/`USING`, `ON 1=1`, or staging/history table joined without `QUALIFY` deduplication. |
| `SG004` | `HIGH` | `NOT IN (SELECT ...)` NULL-trap anti-join. |
| `SG005` | `MEDIUM` | Bare `UNION` causing full sort/hash deduplication. |
| `SG006` | `MEDIUM` | Exact `COUNT(DISTINCT ...)` spill risk on high-cardinality columns. |

## Pairing with Snowflake-Managed MCP Server

When account administrators enable Snowflake's managed HTTPS MCP endpoint (`CREATE MCP SERVER`), use it alongside `snowguard` rather than replacing either layer:

- **Snowflake-Managed MCP (`CORTEX_ANALYST_MESSAGE` / `CORTEX_SEARCH_SERVICE_QUERY`):** Primary governed endpoint for account-level OAuth, Semantic View metrics, and RAG search.
- **`snowguard` (workstation edge):** Zero-DBA fallback using `externalbrowser` SSO, `private_key_path`, or `PROGRAMMATIC_ACCESS_TOKEN` (`token_file_path`), client-side PII redaction before tool outputs leave the laptop, `SG001`-`SG006` + `EXPLAIN` preflight checks, `PreToolUse` secret hooks, and offline DuckDB/SQLite testing.

## Security Model and Limits

- **Driver floor:** Blocks `snowflake-connector-python` versions affected by CVE-2026-15925 (`3.17.4-3.18.0`, `4.0.0-4.7.0`) and `<3.18.1`. Flags `5.x` when `snowflake-snowpark-python` is installed in the same environment.
- **Transport:** Rejects `insecure_mode`, `disable_ocsp_checks`, and `verify=False`. Injects OS root CAs via `truststore` and appends `localhost,127.0.0.1` to `NO_PROXY` for `externalbrowser` SSO callbacks.
- **Credentials:** Rejects `--password` CLI flags, inline plaintext `password`/`passcode`/`token` entries in `connections.toml`, and nested `[connections.<name>]` syntax. Supports `externalbrowser`, `private_key_path`, and `PROGRAMMATIC_ACCESS_TOKEN` / `OAUTH` via file-referenced `token_file_path` (with POSIX `chmod 600` checks in `doctor`). Falls back to `SNOWFLAKE_DEFAULT_CONNECTION_NAME` (or `SNOWFLAKE_CONNECTION_NAME`) when no profile is passed.
- **SQL policy:** Comment- and string-aware lexer blocks multi-statement stacking, CTE mutations (`WITH d AS (DELETE ...)`), catastrophic commands (`DROP`, `TRUNCATE`, `GRANT`, `REVOKE`, `PUT`, stage `GET`, `REMOVE`, `UNDROP`, `ALTER ACCOUNT/USER/ROLE/...`), and excluded databases/schemas (`SNOWFLAKE`, `INFORMATION_SCHEMA`, `TEMP`), including inside `DESCRIBE SEMANTIC VIEW` and `FROM SEMANTIC_VIEW(...)`. Allows semi-structured `GET(variant, key)` and exempts `SELECT * FROM SEMANTIC_VIEW(...)` from `SG002`.
- **PII redaction:** Redacts matching column names, SQL-aliased/expression-wrapped projections derived from PII columns (including simple CTEs), and inline email, IBAN, SSN, national-ID, and international phone strings.
- **IDE hook:** Blocks agent reads and edits on `.env*` (except `.env.example`), `connections.toml` (except `.example`), `secrets.toml`, and `*.p8`/`*.pem`/`*.key`/`*.pfx`/`*.token` (except `.example`); blocks `--password`, `--no-redact`, TLS bypass flags, `DROP`/`TRUNCATE`, and `git add -f` on secrets or exports.
- **Audit logging:** Set `SNOWGUARD_AUDIT_LOG` (or `GuardPolicy(audit_log_path=...)`) to record metadata-only JSONL lines (timestamp, backend, SQL SHA-256, row count, redacted columns, duration).
- **Server-side boundary:** Client-side checks are defense-in-depth only. Authoritative access control and PII masking must be enforced in Snowflake using least-privilege roles, Dynamic Data Masking, and warehouse resource monitors.

## Development

```bash
make check   # ruff check + scripts/check_limits.py + pytest
make demo    # offline analyzer and redacted query demo
```

MIT License. See [`LICENSE`](LICENSE).
