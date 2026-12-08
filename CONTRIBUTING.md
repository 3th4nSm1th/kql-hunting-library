# Contributing

Queries are defined in `src/NN-tactic.txt`. Never edit files in `queries/` directly — they are built by `build.py`.

## Block format

Each query is one block. Blocks start with `#### ID:` and the metadata is separated from the KQL by a line containing only `----`.

```
#### ID: EXE-015
Title: Short, specific title
MITRE: T1059.001, T1027
Platform: Defender XDR
Tables: DeviceProcessEvents
Description: One to three sentences on what the query finds and why it matters.
Tuning: Optional. Known noise sources and how to exclude them.
----
let lookback = 7d;
DeviceProcessEvents
| where Timestamp > ago(lookback)
| ...
```

### Rules

- **ID** — category prefix plus a three-digit number, unique across the repo. Prefixes in use: `IA`, `EXE`, `PER`, `PRV`, `DEF`, `CRED`, `DISC`, `LAT`, `COL`, `C2`, `EXF`, `IMP`, `ID`, `EML`, `TRI`.
- **MITRE** — comma-separated technique IDs (`T1059` or `T1059.001`). Links are generated automatically. Use `N/A` for utility queries.
- **Platform** — `Defender XDR`, `Defender XDR (Defender for Identity)` or `Sentinel`.
- Start each query with `let lookback = ...;` so the time window is easy to change.
- Put tunable values (thresholds, allowlists, placeholders) in `let` statements at the top.
- Prefer `has` / `has_any` over `contains` when matching whole terms; it is much faster.
- Use verbatim strings (`@"..."`) for regex and Windows paths. Use `\x22` in a regex for a literal double quote.
- Avoid apostrophes in `//` comments inside queries; the validator strips comments after strings.

## Workflow

```bash
python3 build.py --check   # validate only
python3 build.py           # validate and regenerate queries/, INDEX.md, queries.json, README stats
```
