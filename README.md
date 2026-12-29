<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <img src="assets/logo.svg" alt="snowguard" width="440">
  </picture>
</p>

Python wrapper for `snowflake-connector-python` with CVE-2026-15925 version checks, OS TLS truststore integration, `NO_PROXY` loopback handling, static SQL analysis, PII redaction, a local DuckDB/SQLite test backend, and a stdlib `stdio`/HTTP MCP server.

Core functionality requires Python 3.11+ and the Python standard library only.

## Installation

`snowguard` is distributed from this repository (not published on public PyPI). Build an internal wheel from a reviewed tag or commit and verify hashes in your package index:

```bash
# Build a wheel from a pinned release tag or local checkout
python -m pip wheel --no-deps .

# Install from the pinned v0.7.2 release archive (Windows/Linux without git.exe)
pip install "snowguard[snowflake,twin] @ https://github.com/DKAnord/snowguard/archive/refs/tags/v0.7.2.zip"

# Optional extras:
#   [corporate]  truststore>=0.10.0, keyring>=25.5.0
#   [snowflake]  snowflake-connector-python>=4.8.1,<5.0.0 + truststore + keyring
#   [twin]       duckdb>=1.4.2, pyarrow>=26.0.1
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

# Zero-scan 2D warehouse scan + client Wire/Arrow/Pandas RAM preflight (GREEN / AMBER / RED)
snowguard preflight --twin --strict --param "2026-01-01" "SELECT REGION, SUM(AMOUNT) AS S FROM ORDERS WHERE ORDER_DATE >= ? GROUP BY 1"

# Export a bounded, PII-redacted dataset to a local Parquet/CSV directory for offline tests
snowguard snapshot CUSTOMERS --twin --out .snowguard/twin

# Query with optional TTL cache (.snowguard/cache/, 0600 on POSIX), bound params, file/stdin input, and Excel-safe CSV
snowguard query --twin --cache-ttl 300 "SELECT CUSTOMER_ID, CONTACT_EMAIL, PHONE_NUMBER FROM CUSTOMERS"
snowguard query --twin --param "CUST-01" "SELECT ORDER_ID, AMOUNT FROM ORDERS WHERE CUSTOMER_ID = ?"
snowguard query query.sql --twin --format csv --excel-bom --out customers.csv
```

## Python API

```python
from snowguard import GuardPolicy, GuardedSnowflakeClient

# Live Snowflake connection via ~/.snowflake/connections.toml
policy = GuardPolicy(max_rows=100, redact_pii=True, audit_log_path=None)
with GuardedSnowflakeClient(profile="readonly", policy=policy) as client:
    pf = client.preflight("SELECT ORDER_ID, AMOUNT FROM ORDERS WHERE REGION = ?", params=["EU"])
    result = client.query("SELECT ORDER_ID, AMOUNT FROM ORDERS")
    print(result.to_markdown_table())
    csv_text = result.to_safe_csv()  # formula-prefix neutralized (CWE-1236)

# Local DuckDB (or SQLite fallback) backend
with GuardedSnowflakeClient(twin=True) as local:
    res = local.query("SELECT CUSTOMER_ID, CONTACT_EMAIL, PHONE_NUMBER AS P FROM CUSTOMERS")
    # Both CONTACT_EMAIL and aliased P are replaced with "[REDACTED_PII]"
    table = res.to_arrow()
```

`ConnectionProfile.to_connect_params()` sets safe Snowflake defaults on every connection: `ocsp_fail_open=False`, `STATEMENT_TIMEOUT_IN_SECONDS=30`, `ABORT_DETACHED_QUERY=True`, and `QUERY_TAG="snowguard:<profile>"`. On live sessions, `snowguard` runs `USE SECONDARY ROLES NONE` and verifies active `account`, `user`, `role`, `warehouse`, and secondary roles unless overridden in `connections.toml`. Pass `--verify-live` to `snowguard doctor` to verify an active session.

## IDE Setup (Claude Code and VS Code)

```bash
snowguard init --target all --profile readonly
# Opt in to profile-pinned Bash allow rules only if MCP stdio is not used:
snowguard init --target claude --profile readonly --allow-shell
```

`init` merges managed blocks idempotently without overwriting existing repository rules, permissions, or MCP servers:

- **Claude Code:** updates `CLAUDE.md`, `.claude/skills/snowflake-safe-query/SKILL.md`, `.claude/settings.json` (no `Bash` allow rules unless `--allow-shell` is passed, no `enabledMcpjsonServers` unless `--trust-mcp` is passed, `PreToolUse` hook covering `Bash|Read|Grep|Edit|Write|MultiEdit`), and root `.mcp.json` (`mcpServers` schema). There is no fallback to unguarded `snow sql`.
- **VS Code:** updates `.vscode/mcp.json` (`servers` schema), `.github/hooks/snowguard-hooks.json`, and `.github/copilot-instructions.md`.
- **Runner resolution:** `--runner auto` uses `uv run snowguard` when `uv.lock` exists in the repository root, or `snowguard` otherwise (`--runner uv|python|snowguard` overrides).
- **Single server default:** registers only `snowguard-ro`; pass `--with-twin` to also register `snowguard-twin`.

Standalone config templates are also available under [`examples/ide-configs/`](examples/ide-configs/).

## Direct MCP Usage (`stdio` and Local HTTP)

Register `snowguard` directly as a read-only MCP server without extra MCP framework dependencies:

```bash
# Claude Code (user-scoped, skips per-repo .mcp.json approval prompts)
claude mcp add --transport stdio --scope user snowguard-ro -- snowguard mcp --profile readonly --max-rows 100

# Local Streamable HTTP MCP (single-user loopback only; requires >=16-char Bearer token)
SNOWGUARD_MCP_TOKEN="replace-with-24-char-random-token" snowguard mcp --transport http --host 127.0.0.1 --port 8765 --profile readonly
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

## MCP Tools

8 tools advertise `readOnlyHint: true` and `destructiveHint: false`; `snowflake_append_insight` writes to session memory and advertises `readOnlyHint: false`:

| Tool | Description |
| :--- | :--- |
| `snowflake_list_objects` | Lists databases, schemas, tables, views, or native `semantic_views` with exclusion filtering. |
| `snowflake_describe_table` | Describes a table or Snowflake Semantic View (`object_kind="semantic_view"`) with `pii_redacted` flags. |
| `snowflake_schema_pack` | Compact Markdown schema digest (single scoped `SHOW COLUMNS` call) with qualified table names, keyword `search` ranking, and column comments. |
| `snowflake_check_sql` | Runs static rules `SG001`-`SG006` locally. |
| `snowflake_explain_query` | Runs `EXPLAIN USING JSON` (live) or `EXPLAIN` (local) with `pass`/`warn`/`unknown` status and active policy checks. |
| `snowflake_preflight` | Zero-scan 2D warehouse scan, partition pruning, credit, and client Wire/Arrow/Pandas RAM preflight (`GREEN`/`AMBER`/`RED`, bound `params`, omits SQL text). |
| `snowflake_read_query` | Enforces read-only policy, bound `params`, `format` (`json`, `markdown`, or token-saving columnar `compact`), `N+1` truncation detection, strict byte budget, lossless `Decimal` JSON, and PII redaction (omits SQL text from JSON/cache). |
| `snowflake_doctor` | Reports CVE-2026-15925 driver compliance, readiness, and boolean TLS/proxy flags (omits internal hostnames and file paths). |
| `snowflake_append_insight` | Appends a PII-scrubbed note to session resource `memo://snowguard/insights` (`readOnlyHint: false`). |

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

- **Driver and dependency floors:** Blocks `snowflake-connector-python` pre-releases, `<4.8.1`, and `5.0.0-5.1.x` (`CVE-2026-15925` and `CVE-2026-123859`). Flags `5.x` when `snowflake-snowpark-python` is installed. Enforces `duckdb>=1.4.2`, `pyarrow>=26.0.1`, `urllib3>=2.8.0`, `cryptography>=49.0.0`, and `requests>=2.34.2` in runtime checks and `doctor`.
- **Transport and HTTP MCP:** Prefer one `stdio` process per user. Rejects `insecure_mode`, `disable_ocsp_checks`, and `verify=False`, sets `ocsp_fail_open=False` explicitly by default, and allows opting out of process-wide SSL injection via `inject_os_truststore=False`. Adds `localhost,127.0.0.1,::1` to `NO_PROXY`. Streamable HTTP MCP is single-user loopback only (do not share across users), requires `SNOWGUARD_MCP_TOKEN` (`>=16` chars), checks `Host`/`Origin`, isolates session insights per cryptographic `Mcp-Session-Id`, and contains database errors per request with correlation IDs.
- **Credentials and cache:** Rejects `--password` CLI flags, inline plaintext `password`/`passcode`/`token`, and nested `[connections.<name>]` inside `connections.toml`. Warns on broad POSIX modes and Windows `icacls` ACLs. Query cache keys include account/user/role/warehouse/database/schema/twin fingerprint, params, and policy exclusions; JSON/cache payloads store `sql_sha256` and `query_id` instead of SQL text; expired/corrupt cache entries are deleted on access; snapshot/CLI `--out` files use mode `0600` (`0700` dirs) on POSIX; `.gitignore` excludes `.snowguard/`.
- **SQL policy and offline twin:** Passing `--twin-dir` implies local mode and mixed live/local flags are rejected before loading credentials. Dual-lexer (`backslash_escapes=True/False`, `strict=True`) validation blocks multi-statement stacking, differential quoting, nested/unterminated comments, CTE mutations, `SYSTEM$` side-effect calls, `@stage` reads, admin `SHOW` targets, external read functions (`read_csv`, `read_parquet`, `getenv`), and excluded databases/schemas. DuckDB disables external access/auto-install and locks configuration; SQLite uses a read-only `set_authorizer` with a thread lock (`check_same_thread=False`).
- **Analytical fidelity and PII redaction:** Probes `N+1` rows when policy injects a limit, enforces `max_result_bytes` including row 0, reports `completeness` (`complete`, `truncated_rows`, `truncated_bytes`, `user_limited`), disambiguates duplicate column names (`TOTAL`, `TOTAL_2`), preserves exact `Decimal` values in Python/Arrow/Parquet/CSV, and encodes `Decimal` losslessly as exact strings in JSON. Redacts individual/customer name columns (`CUSTOMER_NAME`, `USER_NAME`, etc.) while keeping metadata object names (`TABLE_NAME`, `COLUMN_NAME`), scrubs memos/comments/errors, and propagates taint across CTEs/subqueries/set ops/nested `VARIANT`.
- **IDE integration and audit:** `SKILL.md` scopes `allowed-tools` to `mcp__snowguard-ro__*` and removes any unguarded `snow sql` fallback. `snowguard init` omits `Bash` allow rules unless `--allow-shell` is passed (pinning `--profile`) and omits `enabledMcpjsonServers` unless `--trust-mcp` is passed. `SNOWGUARD_AUDIT_LOG` (or `GuardPolicy(audit_log_path=...)`) records metadata-only JSONL events across queries, cache hits, `explain`, `schema_pack`, `snapshot`, policy rejections, and query errors, failing closed if the log cannot be written.
- **Server-side boundary:** Client-side checks are defense-in-depth only. Authoritative access control, secondary-role restrictions, and PII masking must be enforced in Snowflake using dedicated least-privilege roles, Dynamic Data Masking, and warehouse resource monitors.

## Development

```bash
make check   # ruff check + scripts/check_limits.py + pytest
make demo    # offline analyzer and redacted query demo
```

MIT License. See [`LICENSE`](LICENSE).
