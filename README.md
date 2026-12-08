# KQL Threat Hunting Library

[![Validate queries](https://github.com/3th4nSm1th/kql-hunting-library/actions/workflows/validate.yml/badge.svg)](https://github.com/3th4nSm1th/kql-hunting-library/actions/workflows/validate.yml)

A personal reference library of KQL hunting queries for **Microsoft Defender XDR Advanced Hunting** and **Microsoft Sentinel**, organized by MITRE ATT&CK tactic. Every query lives in its own `.kql` file with a metadata header covering what it finds, which tables it needs, the ATT&CK mapping, and tuning notes.

<!-- STATS:START -->
**160 hunting queries** in 15 categories, mapped to **169 MITRE ATT&CK techniques and sub-techniques**.

| Folder | Category | Queries |
|---|---|---|
| [`queries/01-initial-access`](queries/01-initial-access) | Initial Access | 10 |
| [`queries/02-execution`](queries/02-execution) | Execution | 14 |
| [`queries/03-persistence`](queries/03-persistence) | Persistence | 14 |
| [`queries/04-privilege-escalation`](queries/04-privilege-escalation) | Privilege Escalation | 8 |
| [`queries/05-defense-evasion`](queries/05-defense-evasion) | Defense Evasion | 14 |
| [`queries/06-credential-access`](queries/06-credential-access) | Credential Access | 13 |
| [`queries/07-discovery`](queries/07-discovery) | Discovery | 10 |
| [`queries/08-lateral-movement`](queries/08-lateral-movement) | Lateral Movement | 10 |
| [`queries/09-collection`](queries/09-collection) | Collection | 8 |
| [`queries/10-command-and-control`](queries/10-command-and-control) | Command and Control | 10 |
| [`queries/11-exfiltration`](queries/11-exfiltration) | Exfiltration | 8 |
| [`queries/12-impact`](queries/12-impact) | Impact | 8 |
| [`queries/13-identity-cloud`](queries/13-identity-cloud) | Identity and Cloud (Entra ID / M365) | 16 |
| [`queries/14-email`](queries/14-email) | Email Threats | 7 |
| [`queries/15-triage`](queries/15-triage) | Triage and IR Utilities | 10 |
<!-- STATS:END -->

Browse everything in **[INDEX.md](INDEX.md)**, or use `queries.json` for tooling.

## Example: beaconing detection

From [`C2-001`](queries/10-command-and-control/C2-001-periodic-beaconing-to-public-ips.kql). It flags process-to-destination pairs whose connection intervals are suspiciously regular, the signature of an implant calling home on a timer.

```kql
let lookback = 1d;
let minConnections = 20;
let maxJitterRatio = 0.2;
DeviceNetworkEvents
| where Timestamp > ago(lookback)
| where RemoteIPType == "Public" and ActionType == "ConnectionSuccess"
| project Timestamp, DeviceId, DeviceName, InitiatingProcessFileName, RemoteIP, RemoteUrl, RemotePort
| sort by DeviceId asc, InitiatingProcessFileName asc, RemoteIP asc, Timestamp asc
| extend PrevTs = iff(DeviceId == prev(DeviceId) and InitiatingProcessFileName == prev(InitiatingProcessFileName)
                      and RemoteIP == prev(RemoteIP), prev(Timestamp), datetime(null))
| where isnotnull(PrevTs)
| extend DeltaSec = datetime_diff("second", Timestamp, PrevTs)
| summarize Connections = count(), AvgDeltaSec = avg(DeltaSec), StdDeltaSec = stdev(DeltaSec)
    by DeviceName, InitiatingProcessFileName, RemoteIP
| where Connections >= minConnections and AvgDeltaSec >= 30
| extend JitterRatio = round(StdDeltaSec / AvgDeltaSec, 3)
| where JitterRatio <= maxJitterRatio
| order by JitterRatio asc, Connections desc
```

(The full version in the repo includes an exclusion list for known chatty processes.)

## Repository layout

```
.
├── queries/            # Built .kql files, one folder per tactic (copy from here)
├── src/                # Query definitions, one file per tactic (edit here)
├── docs/               # KQL tips and conventions
├── build.py            # Validates src/ and builds queries/, INDEX.md, queries.json
├── INDEX.md            # Catalog of all queries (built by build.py)
└── queries.json        # Machine-readable catalog (built by build.py)
```

### How the build works

Queries are written once in `src/`, with metadata (ATT&CK mapping, platform, tables, tuning notes) alongside the KQL. `build.py` validates every definition (required fields, unique IDs, balanced brackets and quotes), then produces a consistently formatted `.kql` file per query plus the catalog. A GitHub Actions workflow runs the same validation on every push, so the library cannot drift out of a consistent, working format.

## Using a query

1. Open the `.kql` file and read the header, especially **Platform**, **Tables** and **Tuning**.
2. Paste it into Defender XDR → Hunting → Advanced hunting, or into Sentinel → Logs.
3. Adjust the `let` variables at the top (`lookback`, thresholds, allowlists, placeholders like `HOSTNAME` or `contoso.com`).
4. Run it, review, tune, and save it as a custom detection or analytics rule if it proves itself.

### Platform tags

| Tag | Where it runs | Time column |
|---|---|---|
| `Defender XDR` | Advanced Hunting (also Sentinel if Defender tables are streamed) | `Timestamp` |
| `Defender XDR (Defender for Identity)` | Advanced Hunting with MDI deployed | `Timestamp` |
| `Sentinel` | Sentinel / Log Analytics, or the unified Defender portal with Sentinel connected | `TimeGenerated` |

When running a Defender query in Sentinel against streamed tables, `Timestamp` still works. To run a Sentinel query in the unified Defender portal, keep `TimeGenerated`.

### Data requirements worth knowing

- **Advanced Hunting retention is 30 days.** Baseline-style queries (`known` vs `lookback`) are capped by that.
- **`FileProfile()`** enrichment only works in Advanced Hunting.
- **CloudAppEvents** needs Defender for Cloud Apps with the Microsoft 365 connector. `MailItemsAccessed` needs Audit (Premium).
- **SecurityEvent** queries need DC security logs (4662, 4768, 4769, 4624) in Sentinel with the matching audit policies on.
- **Identity\*** tables need Defender for Identity sensors on your DCs.

## Adding or changing queries

Edit or add a block in the right `src/NN-tactic.txt` file (see [CONTRIBUTING.md](CONTRIBUTING.md) for the format), then:

```bash
python3 build.py          # validate + regenerate
git add -A && git commit -m "Add EXE-015 ..."
```

CI runs `python3 build.py --check` and fails if a block is missing metadata, has a duplicate ID, or has unbalanced brackets or quotes. It also fails if the generated files are out of date.

## Pushing to GitHub

```bash
cd kql-hunting-library
git remote add origin https://github.com/<you>/kql-hunting-library.git
git branch -M main
git push -u origin main
```

Consider making the repo **private** if you add organization-specific allowlists, hostnames or domains.

## Disclaimer

These are hunting queries, not tuned detections. Expect false positives, validate against your own environment, and test before turning anything into an automated rule. Table and column names follow Microsoft's published schemas; if Microsoft renames a field, update the source block and rebuild.

## License

MIT — see [LICENSE](LICENSE).
