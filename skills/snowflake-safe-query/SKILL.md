---
name: snowflake-safe-query
description: Query and inspect Snowflake schemas, views, and SQL using snowguard. Use whenever the user asks about Snowflake databases, schemas, tables, views, or SQL queries.
allowed-tools: mcp__snowguard-ro__snowflake_list_objects, mcp__snowguard-ro__snowflake_describe_table, mcp__snowguard-ro__snowflake_schema_pack, mcp__snowguard-ro__snowflake_check_sql, mcp__snowguard-ro__snowflake_explain_query, mcp__snowguard-ro__snowflake_preflight, mcp__snowguard-ro__snowflake_read_query, mcp__snowguard-ro__snowflake_doctor, mcp__snowguard-ro__snowflake_append_insight
---

# Snowflake Query Workflow

1. Do not pause to ask the user to configure an external Snowflake MCP connector, and never ask for passwords or tokens.
2. If `mcp__snowguard-ro__*` tools are active in the session, call:
   - `snowflake_schema_pack`
   - `snowflake_check_sql` / `snowflake_explain_query`
   - `snowflake_preflight`
   - `snowflake_read_query` (`format="compact"` for multi-row results)
3. Otherwise run `snowguard` via `Bash` using profile `readonly` from `~/.snowflake/connections.toml`. Run each command standalone (no `cd`, `&&`, or pipes) so allow rules match:
   - Schema summary: `snowguard schema-pack --profile readonly`
   - Static SQL check: `snowguard check-sql "<SQL>"`
   - Cost estimate: `snowguard explain --profile readonly "<SQL>"`
   - Zero-scan load & RAM preflight: `snowguard preflight --profile readonly "<SQL>"`
   - Read-only query: `snowguard query --profile readonly --format markdown "<SQL>"`
   - Local test backend: `snowguard query --twin --format markdown "<SQL>"`
   - If `snowguard` is not installed, stop and ask the user to install `snowguard`; do not fall back to unguarded database CLIs.
4. Keep queries read-only (`SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `EXPLAIN`) with `LIMIT <= 200`. Never pass `--password`, `--no-redact`, `insecure_mode`, or `disable_ocsp_checks`.
