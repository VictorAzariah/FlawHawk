#!/usr/bin/env python3
"""
Metadata-only offline Exploit-DB lookup CLI (`searchsploit` compatible JSON/text output).
Reads `files_exploits.csv` (titles, CVEs, EDB-IDs, dates, platforms, reference URLs ONLY).
Never stores, mirrors, downloads, or prints exploit source code.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from pathlib import Path
from typing import Dict, List

def _csv_candidates() -> tuple[Path, ...]:
    cands: list[Path] = []
    explicit = os.environ.get("EXPLOITDB_CSV_PATH", "").strip()
    if explicit:
        cands.append(Path(explicit))
    data_dir = os.environ.get("FLAWHAWK_DATA_DIR", "").strip()
    if data_dir:
        cands.append(Path(data_dir) / "intel_cache" / "files_exploits.csv")
    cands.extend([
        Path("/data/intel_cache/files_exploits.csv"),
        Path("/opt/flawhawk-intel/files_exploits.csv"),
    ])
    return tuple(cands)


def _find_csv() -> Path | None:
    for cand in _csv_candidates():
        try:
            if str(cand) and cand.is_file():
                return cand
        except OSError:
            continue
    return None


def _search(csv_path: Path, terms: List[str], *, cve_mode: bool = False, limit: int = 50) -> List[Dict[str, str]]:
    clean_terms = [tok.lower() for raw in terms for tok in raw.split() if tok.strip()]
    if not clean_terms:
        return []
    matches: List[Dict[str, str]] = []
    with csv_path.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            edb_id = str(row.get("id") or "").strip()
            if not edb_id.isdigit():
                continue
            desc = str(row.get("description") or "").strip()
            codes = str(row.get("codes") or "").strip()
            hay = codes.lower() if cve_mode else f"{desc} {codes} {row.get('platform', '')}".lower()
            if all(t in hay for t in clean_terms):
                matches.append({
                    "Title": desc,
                    "EDB-ID": edb_id,
                    "Date_Published": str(row.get("date_published") or row.get("date") or ""),
                    "Author": str(row.get("author") or ""),
                    "Type": str(row.get("type") or ""),
                    "Platform": str(row.get("platform") or ""),
                    "Codes": codes,
                    "URL": f"https://www.exploit-db.com/exploits/{edb_id}",
                })
                if len(matches) >= limit:
                    break
    return matches


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="searchsploit",
        description="Offline Exploit-DB metadata lookup (advisory IDs/titles/CVEs/URLs only; no exploit source code).",
    )
    parser.add_argument("-j", "--json", action="store_true", help="Output Exploit-DB compatible JSON metadata.")
    parser.add_argument("--cve", action="store_true", help="Match strictly against CVE/code identifiers.")
    parser.add_argument("-m", "--mirror", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("-x", "--examine", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--limit", type=int, default=50, help="Maximum metadata rows to return.")
    parser.add_argument("terms", nargs="*", help="Search terms (e.g. 'OpenSSH 8.9' or 'CVE-2021-41773').")
    args = parser.parse_args(argv)

    if args.mirror or args.examine:
        sys.stderr.write("Metadata-only mode: exploit source mirroring/viewing (-m/-x) is disabled in FlawHawk.\n")
        return 2

    csv_path = _find_csv()
    if not csv_path:
        if args.json:
            print(json.dumps({"SEARCH": " ".join(args.terms), "RESULTS_EXPLOIT": []}))
        else:
            sys.stderr.write("Offline Exploit-DB metadata CSV not found at /opt/flawhawk-intel/files_exploits.csv.\n")
        return 1

    if not args.terms:
        if args.json:
            print(json.dumps({"SEARCH": "", "CSV_PATH": str(csv_path), "RESULTS_EXPLOIT": []}))
        else:
            print(f"Exploit-DB metadata index ready: {csv_path}")
        return 0

    results = _search(csv_path, args.terms, cve_mode=args.cve, limit=max(1, min(args.limit, 200)))
    if args.json:
        print(json.dumps({"SEARCH": " ".join(args.terms), "DB_MODE": "metadata_only", "RESULTS_EXPLOIT": results}))
        return 0

    if not results:
        print("Exploits: No Results")
        return 0

    print(f"{'EDB-ID':<8} {'Platform':<14} {'Title':<68} URL")
    print("-" * 120)
    for r in results:
        print(f"{r['EDB-ID']:<8} {r['Platform'][:13]:<14} {r['Title'][:67]:<68} {r['URL']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
