# Samples

This folder holds **harmless** test fixtures only. No live malware is stored in
this repository, and the triage engine never executes the files it inspects.

- `benign_test.txt` — a plain text file containing marker strings (suspicious
  API names, persistence keywords, a documentation IP, and a demo IOC string)
  that exercise the detection rules. It is **not** malware.

## Testing with the EICAR file (optional, do it yourself)

To see detection against the industry-standard **EICAR** anti-malware test file,
download it yourself from <https://www.eicar.org/download-anti-malware-testfile/>
into a folder your antivirus excludes, then:

```
python -m triage scan path\to\eicar.com
```

EICAR is intentionally **not** committed here so it does not trip endpoint
protection when the repo is cloned.

## Testing PE analysis

Point the scanner at any benign Windows executable you already have, e.g.:

```
python -m triage scan C:\Windows\System32\notepad.exe --verbose
```

Do not copy system binaries into this repo.
