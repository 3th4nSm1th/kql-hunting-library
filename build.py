#!/usr/bin/env python3
"""
Build the KQL hunting library.

Query definitions live in src/*.txt (one file per tactic). This script turns
them into:

  queries/<tactic>/<ID>-<slug>.kql   one file per query, with a metadata header
  INDEX.md                            browsable catalog grouped by tactic
  queries.json                        machine-readable catalog
  README.md                           stats block between the STATS markers

Usage:
  python3 build.py           validate and build
  python3 build.py --check   validate only (used by CI), exit 1 on problems

Source format (see CONTRIBUTING.md):

  #### ID: EXE-001
  Title: Short title
  MITRE: T1059.001
  Platform: Defender XDR
  Tables: DeviceProcessEvents
  Description: What the query finds and why it matters.
  Tuning: Optional notes on noise and exclusions.
  ----
  <KQL>
"""
import json
import re
import shutil
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
OUT = ROOT / "queries"
REQUIRED = ["ID", "Title", "MITRE", "Platform", "Tables", "Description"]
ID_RE = re.compile(r"^[A-Z0-9]+-\d{3}$")
SPECIAL_NAMES = {
    "command-and-control": "Command and Control",
    "identity-cloud": "Identity and Cloud (Entra ID / M365)",
    "email": "Email Threats",
    "triage": "Triage and IR Utilities",
}


def tactic_name(stem: str) -> str:
    name = stem.split("-", 1)[1]
    return SPECIAL_NAMES.get(name, name.replace("-", " ").title())


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60].rstrip("-")


def mitre_links(field: str):
    return [
        (t, "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/")
        for t in re.findall(r"T\d{4}(?:\.\d{3})?", field)
    ]


def strip_literals(q: str) -> str:
    q = re.sub(r'@"[^"]*"', '""', q)
    q = re.sub(r"@'[^']*'", "''", q)
    q = re.sub(r'"(?:\\.|[^"\\\n])*"', '""', q)
    q = re.sub(r"'(?:\\.|[^'\\\n])*'", "''", q)
    q = re.sub(r"//[^\n]*", "", q)
    return q


def lint(q: str):
    problems = []
    s = strip_literals(q)
    for o, c in ("()", "[]", "{}"):
        if s.count(o) != s.count(c):
            problems.append(f"unbalanced {o}{c} ({s.count(o)} vs {s.count(c)})")
    if '"' in s.replace('""', "") or "'" in s.replace("''", ""):
        problems.append("unterminated string literal")
    return problems


def parse_file(path: Path):
    text = path.read_text(encoding="utf-8")
    entries = []
    for chunk in re.split(r"^#### ", text, flags=re.M)[1:]:
        head, sep, body = chunk.partition("\n----\n")
        if not sep:
            first = head.splitlines()[0] if head else "?"
            raise ValueError(f"{path.name}: block '{first}' has no ---- separator")
        meta = {}
        for line in head.strip().splitlines():
            key, _, val = line.partition(":")
            meta[key.strip()] = val.strip()
        meta["Query"] = body.strip("\n").rstrip() + "\n"
        meta["TacticDir"] = path.stem
        meta["Tactic"] = tactic_name(path.stem)
        entries.append(meta)
    return entries


def render(e) -> str:
    lines = ["// " + "=" * 88]

    def field(label, value):
        prefix = f"// {label:<12} "
        wrapped = textwrap.wrap(value, width=92 - len(prefix)) or [""]
        lines.append(prefix + wrapped[0])
        for cont in wrapped[1:]:
            lines.append("//" + " " * (len(prefix) - 2) + cont)

    field("ID:", e["ID"])
    field("Title:", e["Title"])
    field("Tactic:", e["Tactic"])
    field("MITRE:", e["MITRE"])
    field("Platform:", e["Platform"])
    field("Tables:", e["Tables"])
    field("Description:", e["Description"])
    if e.get("Tuning"):
        field("Tuning:", e["Tuning"])
    for _, url in mitre_links(e["MITRE"]):
        field("Reference:", url)
    lines.append("// " + "=" * 88)
    return "\n".join(lines) + "\n\n" + e["Query"]


def build_index(entries) -> str:
    out = [
        "# Query Index",
        "",
        "Built by `build.py` from the definitions in `src/`. Edit those, not this file.",
        "",
        f"**{len(entries)} queries** across {len({e['TacticDir'] for e in entries})} categories.",
        "",
    ]
    by_tactic = {}
    for e in entries:
        by_tactic.setdefault(e["TacticDir"], []).append(e)
    out.append("| Category | Queries |")
    out.append("|---|---|")
    for d in sorted(by_tactic):
        anchor = slugify(tactic_name(d))
        out.append(f"| [{tactic_name(d)}](#{anchor}) | {len(by_tactic[d])} |")
    out.append("")
    for d in sorted(by_tactic):
        out.append(f"## {tactic_name(d)}")
        out.append("")
        out.append("| ID | Title | MITRE | Platform | Tables |")
        out.append("|---|---|---|---|---|")
        for e in by_tactic[d]:
            mitre = ", ".join(f"[{t}]({u})" for t, u in mitre_links(e["MITRE"])) or e["MITRE"]
            out.append(
                f"| [{e['ID']}]({e['Path']}) | {e['Title']} | {mitre} | {e['Platform']} | {e['Tables']} |"
            )
        out.append("")
    return "\n".join(out)


def update_readme(entries):
    readme = ROOT / "README.md"
    if not readme.exists():
        return
    by_tactic = {}
    for e in entries:
        by_tactic.setdefault(e["TacticDir"], 0)
        by_tactic[e["TacticDir"]] += 1
    block = [
        "<!-- STATS:START -->",
        f"**{len(entries)} hunting queries** in {len(by_tactic)} categories, mapped to "
        f"**{len({t for e in entries for t, _ in mitre_links(e['MITRE'])})} MITRE ATT&CK techniques and sub-techniques**.",
        "",
        "| Folder | Category | Queries |",
        "|---|---|---|",
    ]
    for d in sorted(by_tactic):
        block.append(f"| [`queries/{d}`](queries/{d}) | {tactic_name(d)} | {by_tactic[d]} |")
    block.append("<!-- STATS:END -->")
    text = readme.read_text(encoding="utf-8")
    text = re.sub(
        r"<!-- STATS:START -->.*?<!-- STATS:END -->", "\n".join(block), text, flags=re.S
    )
    readme.write_text(text, encoding="utf-8")


def main():
    check_only = "--check" in sys.argv
    entries, errors = [], []
    for path in sorted(SRC.glob("*.txt")):
        try:
            entries.extend(parse_file(path))
        except ValueError as ex:
            errors.append(str(ex))

    seen = set()
    for e in entries:
        tag = e.get("ID", "?")
        for k in REQUIRED:
            if not e.get(k):
                errors.append(f"{tag}: missing field '{k}'")
        if not ID_RE.match(tag):
            errors.append(f"{tag}: ID must look like ABC-001")
        if tag in seen:
            errors.append(f"{tag}: duplicate ID")
        seen.add(tag)
        for p in lint(e["Query"]):
            errors.append(f"{tag}: {p}")

    if errors:
        print("Validation failed:\n  " + "\n  ".join(errors))
        sys.exit(1)
    if check_only:
        print(f"OK: {len(entries)} queries validated")
        return

    if OUT.exists():
        shutil.rmtree(OUT)
    for e in entries:
        folder = OUT / e["TacticDir"]
        folder.mkdir(parents=True, exist_ok=True)
        fname = f"{e['ID']}-{slugify(e['Title'])}.kql"
        (folder / fname).write_text(render(e), encoding="utf-8")
        e["Path"] = f"queries/{e['TacticDir']}/{fname}"

    (ROOT / "INDEX.md").write_text(build_index(entries), encoding="utf-8")
    catalog = [
        {k: e[k] for k in ("ID", "Title", "Tactic", "MITRE", "Platform", "Tables", "Description", "Path")}
        | {"Tuning": e.get("Tuning", "")}
        for e in entries
    ]
    (ROOT / "queries.json").write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    update_readme(entries)
    print(f"Built {len(entries)} queries into {OUT.relative_to(ROOT)}/")


if __name__ == "__main__":
    main()
