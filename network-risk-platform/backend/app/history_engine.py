from typing import Dict, List, Set


def summarize_host_snapshot(host) -> Dict:
    ports = sorted([finding.port for finding in host.findings])
    cve_count = sum(len(getattr(finding, "cves", [])) if hasattr(finding, "cves") else 0 for finding in host.findings)

    return {
        "host_id": host.id,
        "scan_id": host.scan_id,
        "ip_address": host.ip_address,
        "risk_score": host.risk_score,
        "risk_level": host.risk_level,
        "ml_priority_score": host.ml_priority_score,
        "ml_priority_level": host.ml_priority_level,
        "ports": ports,
        "port_count": len(ports),
        "cve_count": cve_count,
    }


def compare_host_snapshots(previous_host, current_host) -> Dict:
    previous_ports: Set[int] = {finding.port for finding in previous_host.findings}
    current_ports: Set[int] = {finding.port for finding in current_host.findings}

    new_ports = sorted(list(current_ports - previous_ports))
    removed_ports = sorted(list(previous_ports - current_ports))

    risk_delta = current_host.risk_score - previous_host.risk_score
    ml_priority_delta = (current_host.ml_priority_score or 0) - (previous_host.ml_priority_score or 0)

    return {
        "ip_address": current_host.ip_address,
        "previous_scan_id": previous_host.scan_id,
        "current_scan_id": current_host.scan_id,
        "previous_risk_score": previous_host.risk_score,
        "current_risk_score": current_host.risk_score,
        "risk_score_delta": risk_delta,
        "previous_ml_priority_score": previous_host.ml_priority_score,
        "current_ml_priority_score": current_host.ml_priority_score,
        "ml_priority_score_delta": ml_priority_delta,
        "new_ports": new_ports,
        "removed_ports": removed_ports,
        "exposure_change": (
            "increased" if risk_delta > 0 or len(new_ports) > 0
            else "decreased" if risk_delta < 0 or len(removed_ports) > 0
            else "unchanged"
        )
    }