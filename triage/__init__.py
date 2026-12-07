"""YARA Triage Engine -- static file triage and YARA-based detection.

The engine inspects files statically (hashing, strings, PE structure, YARA
rules, IOC lookups) and never executes the file it analyzes.
"""

__version__ = "1.0.0"
