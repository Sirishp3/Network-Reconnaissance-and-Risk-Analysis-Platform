from typing import List, Dict


def calculate_risk(findings):
    score = 0
    reasons = []

    risky_ports = {
        21: ("FTP exposed", 20),
        22: ("SSH exposed", 15),
        23: ("Telnet exposed", 30),
        25: ("SMTP exposed", 10),
        3306: ("MySQL exposed", 25),
        5432: ("PostgreSQL exposed", 25),
        6379: ("Redis exposed", 30),
        27017: ("MongoDB exposed", 30),
        3389: ("RDP exposed", 20),
    }

    for finding in findings:
        port = finding["port"]
        if port in risky_ports:
            reason, points = risky_ports[port]
            score += points
            reasons.append(reason)

        for cve in finding.get("cves", []):
            severity = (cve.get("severity") or "").lower()
            if severity == "critical":
                score += 25
                reasons.append(f"{cve['cve_id']} critical")
            elif severity == "high":
                score += 15
                reasons.append(f"{cve['cve_id']} high")
            elif severity == "medium":
                score += 8
                reasons.append(f"{cve['cve_id']} medium")

    score = min(score, 100)

    if score >= 70:
        level = "high"
    elif score >= 35:
        level = "medium"
    else:
        level = "low"

    return {
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons[:10]
    }