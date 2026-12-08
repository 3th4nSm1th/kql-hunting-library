# KQL Hunting Tips

A quick reference for writing and tuning hunts in Defender XDR and Sentinel.

## Performance

- **Filter on time first**, then on the most selective column. `where Timestamp > ago(7d)` should be the first line after the table.
- **`has` beats `contains`.** `has` uses the term index; `contains` scans. Use `contains` only for partial-term matches like path fragments.
- **`in` / `in~` beat chains of `or ==`.** Put lists in a `let` as `dynamic([...])`.
- **`matches regex` is expensive.** Narrow with `has` or `FileName in~ (...)` before applying regex.
- **Project early** in big joins so less data moves.
- **Put the smaller table on the left of a `join`**, or use `lookup` when the right side is a small dimension table.
- **Use `leftanti` joins for baselines** (seen now, not seen before) instead of `!in` against large subqueries.

## Patterns used in this library

| Pattern | Example query |
|---|---|
| Baseline vs recent (`leftanti`) | C2-006, IA-010, TRI-006 |
| Burst detection with `bin()` | DISC-003, IMP-003, CRED-009 |
| Sequencing with `sort` + `prev()` | C2-001 beaconing, ID-011 impossible travel |
| Parsing `AdditionalFields` / `RawEventData` | PER-002, DISC-005, EXF-004 |
| Normalizing many tables with `union` | TRI-002, TRI-003, TRI-004 |
| Enrichment with `invoke FileProfile()` | EXE-010, TRI-006, TRI-010 |
| Reason/score columns with `case()` and `iff()` | EXE-005, EXE-011 |

## Handy snippets

```kql
// Parse a JSON column
| extend AF = parse_json(AdditionalFields)
| extend PipeName = tostring(AF.PipeName)

// File extension
| extend Ext = tolower(tostring(split(FileName, ".")[-1]))

// Directory part of a path
| extend Dir = tostring(parse_path(FolderPath).DirectoryPath)

// Decode a base64 PowerShell payload (UTF-16LE)
| extend Decoded = replace_regex(base64_decode_tostring(B64), @"\x00", "")

// Pull an external IOC list (Advanced Hunting and Sentinel both support externaldata)
let iocs = externaldata(Indicator:string) [@"https://example.org/iocs.txt"] with (format="txt");
```

## Turning a hunt into a detection

1. Run it over 30 days and record the false-positive sources.
2. Add exclusions as `let` lists, never by deleting logic.
3. Make sure the output includes `Timestamp`, `DeviceId` / `ReportId` (Defender custom detections require them) or the entity columns Sentinel needs for entity mapping.
4. Set the frequency to match the lookback (for example, run every hour over the last hour).
