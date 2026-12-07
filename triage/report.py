"""Triage orchestration plus JSON report, console summary and CSV output."""

import csv
import json
from datetime import datetime, timezone

from triage.hashing import file_identity
from triage.strings import extract_strings
from triage.pe_analysis import analyze_pe
from triage.yara_scan import scan_file
from triage.ioc import load_iocs, check_iocs
from triage.scoring import compute_score


def build_report(path, rules_dir, iocs_path, min_str_len=4):
    """Run the full static triage pipeline and return a structured report."""
    identity = file_identity(path)
    strings_res = extract_strings(path, min_str_len)
    pe_info = analyze_pe(path)
    yara_res = scan_file(path, rules_dir)
    iocs = load_iocs(iocs_path)
    ioc_hits = check_iocs(identity, strings_res, iocs)
    score, level, reasons = compute_score(yara_res.get("matches", []), pe_info, ioc_hits)
    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "file": identity,
        "pe": pe_info,
        "strings_summary": {
            "ascii_count": len(strings_res.get("ascii", [])),
            "utf16le_count": len(strings_res.get("utf16le", [])),
            "min_length": strings_res.get("min_length"),
        },
        "yara": yara_res,
        "ioc_hits": ioc_hits,
        "risk": {"score": score, "level": level, "reasons": reasons},
    }


def write_json(report, out_path):
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    return out_path


def print_summary(report, verbose=False):
    f = report["file"]
    risk = report["risk"]
    print("=" * 62)
    print(f"File   : {f['path']}")
    print(f"Size   : {f['size_bytes']} bytes")
    print(f"SHA-256: {f['hashes']['sha256']}")

    pe = report["pe"]
    if pe.get("is_pe"):
        print(f"PE     : {len(pe.get('sections', []))} sections, "
              f"{pe.get('import_count', 0)} imports")
        if pe.get("suspicious_imports"):
            print(f"         suspicious imports: {', '.join(pe['suspicious_imports'])}")
        if pe.get("writable_executable_sections"):
            print(f"         W+X sections: {', '.join(pe['writable_executable_sections'])}")
        if pe.get("high_entropy_sections"):
            print(f"         high-entropy: {', '.join(pe['high_entropy_sections'])}")

    yara_matches = report["yara"].get("matches", [])
    print(f"YARA   : {len(yara_matches)} rule match(es)")
    for match in yara_matches:
        attack = match.get("attack") or "n/a"
        print(f"         [{match['severity']}] {match['rule']}  (ATT&CK {attack})")

    if report["ioc_hits"]:
        print(f"IOC    : {len(report['ioc_hits'])} known indicator(s)")
        for hit in report["ioc_hits"]:
            print(f"         {hit['type']}: {hit['indicator']} - {hit['note']}")

    print("-" * 62)
    print(f"RISK   : {risk['score']}/100  ->  {risk['level']}")
    if verbose:
        for reason in risk["reasons"]:
            print(f"         - {reason}")
    print("=" * 62)


def csv_header():
    return ["file", "sha256", "is_pe", "yara_matches", "suspicious_imports",
            "ioc_hits", "score", "level"]


def report_to_row(report):
    f = report["file"]
    pe = report["pe"]
    return [
        f["path"], f["hashes"]["sha256"], pe.get("is_pe", False),
        len(report["yara"].get("matches", [])),
        len(pe.get("suspicious_imports", [])),
        len(report["ioc_hits"]),
        report["risk"]["score"], report["risk"]["level"],
    ]


def write_csv(rows, out_path):
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(csv_header())
        writer.writerows(rows)
    return out_path
