from typing import Dict, List


SEVERITY_WEIGHTS = {
    "CRITICAL": 30,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
}


def extract_host_features(findings: List[Dict]) -> Dict:
    open_port_count = len(findings)
    risky_port_count = sum(
        1 for f in findings if f["port"] in {21, 22, 23, 25, 3306, 5432, 6379, 27017, 3389}
    )
    db_port_count = sum(
        1 for f in findings if f["port"] in {3306, 5432, 6379, 27017}
    )
    unknown_service_count = sum(
        1 for f in findings if f.get("service") == "unknown"
    )
    cve_count = sum(
        len(f.get("cves", [])) for f in findings
    )
    high_severity_cve_count = sum(
        1
        for f in findings
        for cve in f.get("cves", [])
        if (cve.get("severity") or "").upper() in {"HIGH", "CRITICAL"}
    )

    max_cvss = 0
    for f in findings:
        for cve in f.get("cves", []):
            score = cve.get("score")
            if score is not None:
                max_cvss = max(max_cvss, score)

    return {
        "open_port_count": open_port_count,
        "risky_port_count": risky_port_count,
        "db_port_count": db_port_count,
        "unknown_service_count": unknown_service_count,
        "cve_count": cve_count,
        "high_severity_cve_count": high_severity_cve_count,
        "max_cvss": max_cvss,
    }


def prioritize_host(findings: List[Dict]) -> Dict:
    features = extract_host_features(findings)

    score = 0
    score += features["open_port_count"] * 5
    score += features["risky_port_count"] * 10
    score += features["db_port_count"] * 12
    score += features["unknown_service_count"] * 8
    score += features["cve_count"] * 2
    score += features["high_severity_cve_count"] * 15
    score += int(features["max_cvss"] * 4)

    score = min(score, 100)

    if score >= 75:
        priority = "critical"
    elif score >= 50:
        priority = "high"
    elif score >= 25:
        priority = "medium"
    else:
        priority = "low"

    reasons = []
    if features["db_port_count"] > 0:
        reasons.append("Database services exposed")
    if features["high_severity_cve_count"] > 0:
        reasons.append("High-severity CVEs associated with exposed services")
    if features["unknown_service_count"] > 0:
        reasons.append("Unknown services detected")
    if features["open_port_count"] >= 3:
        reasons.append("Multiple exposed ports detected")

    return {
        "priority_score": score,
        "priority_level": priority,
        "features": features,
        "explanations": reasons
    }