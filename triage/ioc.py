"""Local JSON threat-intelligence (IOC) store and lookups.

The IOC file lists known-bad hashes, strings and IPs. Lookups compare a file's
hashes and extracted strings against that list -- a miniature, offline threat
feed in the same structured-JSON style as the rest of the toolkit.
"""

import json


def load_iocs(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return {"hashes": {"sha256": [], "md5": []}, "strings": [], "ips": []}


def check_iocs(identity, strings_result, iocs):
    """Return a list of IOC hits for the given file."""
    hits = []
    hashes = identity.get("hashes", {})
    sha256 = (hashes.get("sha256") or "").lower()
    md5 = (hashes.get("md5") or "").lower()

    known = iocs.get("hashes", {})
    if sha256 and sha256 in {h.lower() for h in known.get("sha256", [])}:
        hits.append({"type": "hash", "indicator": sha256,
                     "note": "SHA-256 matches known-bad list"})
    if md5 and md5 in {h.lower() for h in known.get("md5", [])}:
        hits.append({"type": "hash", "indicator": md5,
                     "note": "MD5 matches known-bad list"})

    blob = "\n".join(strings_result.get("ascii", []) + strings_result.get("utf16le", []))
    for needle in iocs.get("strings", []):
        if needle and needle in blob:
            hits.append({"type": "string", "indicator": needle,
                         "note": "known-bad string present"})
    for ip in iocs.get("ips", []):
        if ip and ip in blob:
            hits.append({"type": "ip", "indicator": ip,
                         "note": "known-bad IP present"})
    return hits
