"""Extract printable ASCII and UTF-16LE strings from a file's raw bytes.

A lightweight pure-Python equivalent of the Unix ``strings`` utility, with
separate handling for wide (UTF-16LE) strings common in Windows binaries.
"""

import re


def extract_ascii(data, min_len=4, limit=5000):
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    found = [m.group().decode("ascii", "ignore") for m in pattern.finditer(data)]
    return found[:limit]


def extract_utf16le(data, min_len=4, limit=5000):
    pattern = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    found = [m.group().decode("utf-16le", "ignore") for m in pattern.finditer(data)]
    return found[:limit]


def extract_strings(path, min_len=4, limit=5000):
    with open(path, "rb") as fh:
        data = fh.read()
    return {
        "min_length": min_len,
        "ascii": extract_ascii(data, min_len, limit),
        "utf16le": extract_utf16le(data, min_len, limit),
    }
