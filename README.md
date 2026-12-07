# YARA Triage Engine

A static malware-triage CLI. It fingerprints a file, extracts strings, parses
its PE structure, scans it with a library of YARA detection rules, and checks it
against a local threat-intel (IOC) list — then rolls everything into a
severity-scored report mapped to **MITRE ATT&CK**.

> **The engine never executes the file it analyzes.** All analysis is static
> (reads bytes only), which makes it safe to run against untrusted samples.

---

## Features

- **File identification** — MD5 / SHA-1 / SHA-256, size, path.
- **String extraction** — printable ASCII and UTF-16LE (wide) strings.
- **PE static analysis** — sections with per-section **entropy**, writable+executable
  sections, compile timestamp, import table, and flagged **suspicious imports**.
- **YARA scanning** — compiles a folder of `.yar` rules and reports every match
  with its severity and ATT&CK technique.
- **Threat intelligence** — a JSON IOC store of known-bad hashes, strings and IPs,
  with lookups against the scanned file.
- **Risk scoring** — a weighted 0–100 score and a verdict
  (`CLEAN → LOW → MEDIUM → HIGH → CRITICAL`) with a reason breakdown.
- **Reporting** — human-readable console summary, full **JSON** report, and a
  **batch CSV** mode for scanning a whole directory.

---

## Install

```bash
pip install -r requirements.txt
```

`pefile` and `yara-python` are optional at runtime: if either is missing the
engine still runs and simply reports that module as unavailable.

---

## Usage

```bash
# Triage a single file (uses ./rules and ./data/iocs.json by default)
python -m triage scan samples/benign_test.txt --verbose

# Write the full JSON report
python -m triage scan samples/benign_test.txt --json report.json

# Scan a real (benign) PE
python -m triage scan C:\Windows\System32\notepad.exe --verbose

# Batch-scan a directory into a CSV summary
python -m triage batch ./samples --csv results.csv
```

---

## Detection rules

Rules live in [`rules/`](rules/). Each rule's metadata carries a severity and a
MITRE ATT&CK technique id.

| Rule | Detects | ATT&CK | Severity |
|------|---------|--------|----------|
| `Process_Injection_APIs` | `VirtualAllocEx` / `WriteProcessMemory` / `CreateRemoteThread` etc. | T1055 | HIGH |
| `Persistence_Indicators` | Run / RunOnce keys, `schtasks`, Startup folder | T1547 | MEDIUM |
| `Packer_Section_Names` | UPX / ASPack / FSG / Petite / MPRESS section names | T1027.002 | MEDIUM |
| `Network_C2_Indicators` | networking APIs, hardcoded `http://<ip>` URLs | T1071 | MEDIUM |
| `Suspicious_Command_Execution` | `cmd.exe /c`, encoded PowerShell, `WScript.Shell` | T1059 | MEDIUM |

---

## Architecture

```
triage/
  hashing.py      file identity + MD5/SHA-1/SHA-256
  strings.py      ASCII + UTF-16LE string extraction
  pe_analysis.py  PE sections, entropy, imports, suspicious APIs (pefile)
  yara_scan.py    compile + run YARA rules (yara-python)
  ioc.py          load + match the JSON IOC store
  scoring.py      weighted risk score and verdict
  report.py       orchestration + JSON / console / CSV output
  cli.py          argparse CLI (scan / batch)
rules/            YARA detection rules (one concern per file)
data/iocs.json    local threat-intel indicators
samples/          harmless test fixtures (no live malware)
tests/            unit tests for the pure-logic modules
```

Run the tests:

```bash
python -m unittest discover -s tests -v
```

---

## Safety & scope

- Static analysis only — the target file is read, never run.
- No live malware is stored in this repo; `samples/benign_test.txt` is a plain
  text fixture, and EICAR is downloaded by the user if they want to test it.
- The IOC list and rules are small, illustrative starting points, not a
  production detection feed.

## Possible extensions

- Dynamic analysis in an isolated VM (behavioral capture, API tracing).
- Import-hash (imphash) and fuzzy hashing (ssdeep) for sample clustering.
- A larger rule set and automated rule testing in CI.

---

*Built by Dhakshitha Deivanai as a security-research / detection-engineering
learning project.*
