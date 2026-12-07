"""Weighted risk scoring that combines all triage findings into one verdict."""

SEV_WEIGHTS = {"LOW": 10, "MEDIUM": 25, "HIGH": 40, "CRITICAL": 50}


def compute_score(yara_matches, pe_info, ioc_hits):
    """Return (score 0-100, level, human-readable reasons)."""
    score = 0
    reasons = []

    for match in yara_matches:
        sev = str(match.get("severity", "LOW")).upper()
        weight = SEV_WEIGHTS.get(sev, 10)
        score += weight
        reasons.append(f"YARA rule '{match.get('rule')}' ({sev}) +{weight}")

    pe_info = pe_info or {}
    suspicious = pe_info.get("suspicious_imports", [])
    if suspicious:
        add = min(len(suspicious) * 5, 20)
        score += add
        reasons.append(f"{len(suspicious)} suspicious import(s) +{add}")

    wx = pe_info.get("writable_executable_sections", [])
    if wx:
        score += 15
        reasons.append(f"writable+executable section(s): {', '.join(wx)} +15")

    high_entropy = pe_info.get("high_entropy_sections", [])
    if high_entropy:
        score += 10
        reasons.append(f"high-entropy section(s): {', '.join(high_entropy)} +10")

    if ioc_hits:
        score += 50
        reasons.append(f"{len(ioc_hits)} known IOC match(es) +50")

    score = min(score, 100)
    if score >= 80:
        level = "CRITICAL"
    elif score >= 60:
        level = "HIGH"
    elif score >= 35:
        level = "MEDIUM"
    elif score >= 15:
        level = "LOW"
    else:
        level = "CLEAN"
    return score, level, reasons
