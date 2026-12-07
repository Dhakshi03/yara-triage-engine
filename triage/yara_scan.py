"""Compile and run YARA detection rules against a file.

Rules are plain ``.yar`` files in a rules directory. Each match carries the
rule's metadata (severity, MITRE ATT&CK technique, description). Degrades
gracefully when ``yara-python`` is not installed.
"""

import os

try:
    import yara
except ImportError:  # pragma: no cover - optional dependency
    yara = None


def compile_rules(rules_dir):
    """Compile every .yar/.yara file in ``rules_dir`` into one ruleset."""
    if yara is None:
        return None
    filepaths = {}
    for name in sorted(os.listdir(rules_dir)):
        if name.endswith((".yar", ".yara")):
            namespace = os.path.splitext(name)[0]
            filepaths[namespace] = os.path.join(rules_dir, name)
    if not filepaths:
        return None
    return yara.compile(filepaths=filepaths)


def _meta(match):
    return dict(match.meta) if match.meta else {}


def _string_hits(match):
    """Normalise matched-string offsets across yara-python versions."""
    hits = []
    for item in getattr(match, "strings", []):
        try:  # yara-python >= 4.3 (StringMatch objects)
            for inst in item.instances:
                hits.append({"id": item.identifier, "offset": inst.offset})
        except AttributeError:  # older tuple form: (offset, identifier, data)
            hits.append({"id": item[1], "offset": item[0]})
    return hits[:20]


def scan_file(path, rules_dir):
    if yara is None:
        return {"available": False, "reason": "yara-python not installed", "matches": []}
    try:
        rules = compile_rules(rules_dir)
    except yara.Error as exc:
        return {"available": True, "error": f"rule compile failed: {exc}", "matches": []}
    if rules is None:
        return {"available": True, "reason": "no rules found", "matches": []}

    matches = []
    for match in rules.match(path):
        meta = _meta(match)
        matches.append({
            "rule": match.rule,
            "tags": list(match.tags),
            "severity": meta.get("severity", "LOW"),
            "attack": meta.get("attack", ""),
            "description": meta.get("description", ""),
            "matched_strings": _string_hits(match),
        })
    return {"available": True, "matches": matches}
