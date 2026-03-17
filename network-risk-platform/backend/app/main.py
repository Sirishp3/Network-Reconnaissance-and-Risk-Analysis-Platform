import time
import asyncio

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from sqlalchemy.exc import OperationalError

from app.database import engine, SessionLocal
from app import models
from app.vuln_engine import enrich_findings_with_cves
from app.risk_engine import calculate_risk
from app.scanner import scan_host
from app.utils import parse_ports
from app.network_utils import expand_targets
from app.ml_engine import prioritize_host
from app.history_engine import compare_host_snapshots

app = FastAPI(title="Network Risk Platform")


class ScanRequest(BaseModel):
    host: str
    ports: str


@app.get("/")
def read_root():
    return {"message": "Network Risk Platform API is running"}


@app.post("/scan")
async def run_scan(request: ScanRequest):
    try:
        parsed_ports = parse_ports(request.ports)
        targets = expand_targets(request.host)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    start = time.perf_counter()

    host_tasks = [scan_host(target, parsed_ports) for target in targets]
    host_results = await asyncio.gather(*host_tasks)

    all_results = []
    for results in host_results:
        open_results = [r for r in results if r["status"] == "open"]
        all_results.extend(open_results)

    duration = round(time.perf_counter() - start, 4)
    enriched_results = enrich_findings_with_cves(all_results)
    overall_risk = calculate_risk(enriched_results)
    
    ml_priority = prioritize_host(enriched_results)
    
    db = SessionLocal()
    try:
        db_scan = models.Scan(
            target=request.host,
            hosts_scanned=len(targets),
            port_count_requested=len(parsed_ports),
            open_ports_found=len(all_results),
            scan_duration_seconds=duration,
        )
        db.add(db_scan)
        db.commit()
        db.refresh(db_scan)

        for target in targets:
            host_findings = [r for r in enriched_results if r["host"] == target]
            host_risk = calculate_risk(host_findings)
            host_ml_priority = prioritize_host(host_findings)

            db_host = models.Host(
                scan_id=db_scan.id,
                ip_address=target,
                risk_score=host_risk["risk_score"],
                risk_level=host_risk["risk_level"],
                ml_priority_score=host_ml_priority["priority_score"],
                ml_priority_level=host_ml_priority["priority_level"],
            )
            db.add(db_host)
            db.commit()
            db.refresh(db_host)

            for finding in host_findings:
                db_finding = models.Finding(
                    host_id=db_host.id,
                    port=finding["port"],
                    status=finding["status"],
                    service=finding["service"],
                    banner=finding["banner"],
                )
                db.add(db_finding)

        db.commit()

        return {
            "scan_id": db_scan.id,
            "target": request.host,
            "hosts_scanned": len(targets),
            "port_count_requested": len(parsed_ports),
            "open_ports_found": len(all_results),
            "scan_duration_seconds": duration,
            "risk": overall_risk,
            "ml_priority": ml_priority,
            "results": enriched_results
        }

    finally:
        db.close()


@app.get("/scans")
def get_scans():
    db = SessionLocal()
    try:
        scans = db.query(models.Scan).all()
        return [
            {
                "id": scan.id,
                "target": scan.target,
                "hosts_scanned": scan.hosts_scanned,
                "open_ports_found": scan.open_ports_found,
                "scan_duration_seconds": scan.scan_duration_seconds,
                "created_at": scan.created_at,
            }
            for scan in scans
        ]
    finally:
        db.close()


@app.get("/hosts")
def get_hosts():
    db = SessionLocal()
    try:
        hosts = db.query(models.Host).all()
        return [
            {
                "id": host.id,
                "ip_address": host.ip_address,
                "risk_score": host.risk_score,
                "risk_level": host.risk_level,
                "scan_id": host.scan_id,
            }
            for host in hosts
        ]
    finally:
        db.close()

@app.get("/hosts/{ip}")
def get_host_by_ip(ip: str):
    db = SessionLocal()
    try:
        host = db.query(models.Host).filter(models.Host.ip_address == ip).first()

        if not host:
            raise HTTPException(status_code=404, detail="Host not found")

        return {
            "id": host.id,
            "ip_address": host.ip_address,
            "risk_score": host.risk_score,
            "risk_level": host.risk_level,
            "scan_id": host.scan_id,
            "findings": [
                {
                    "port": finding.port,
                    "status": finding.status,
                    "service": finding.service,
                    "banner": finding.banner,
                }
                for finding in host.findings
            ]
        }
    finally:
        db.close()


@app.get("/scans/{scan_id}")
def get_scan_by_id(scan_id: int):
    db = SessionLocal()
    try:
        scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()

        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")

        return {
            "id": scan.id,
            "target": scan.target,
            "hosts_scanned": scan.hosts_scanned,
            "port_count_requested": scan.port_count_requested,
            "open_ports_found": scan.open_ports_found,
            "scan_duration_seconds": scan.scan_duration_seconds,
            "created_at": scan.created_at,
            "hosts": [
                {
                    "id": host.id,
                    "ip_address": host.ip_address,
                    "risk_score": host.risk_score,
                    "risk_level": host.risk_level,
                    "findings": [
                        {
                            "port": finding.port,
                            "status": finding.status,
                            "service": finding.service,
                            "banner": finding.banner,
                        }
                        for finding in host.findings
                    ]
                }
                for host in scan.hosts
            ]
        }
    finally:
        db.close()



@app.get("/risks/{ip}")
def get_risk_by_ip(ip: str):
    db = SessionLocal()
    try:
        host = db.query(models.Host).filter(models.Host.ip_address == ip).first()

        if not host:
            raise HTTPException(status_code=404, detail="Host not found")

        return {
            "ip_address": host.ip_address,
            "risk_score": host.risk_score,
            "risk_level": host.risk_level
        }
    finally:
        db.close()


@app.get("/hosts/{ip}/history")
def get_host_history(ip: str):
    db = SessionLocal()
    try:
        hosts = (
            db.query(models.Host)
            .filter(models.Host.ip_address == ip)
            .order_by(models.Host.scan_id.asc())
            .all()
        )

        if not hosts:
            raise HTTPException(status_code=404, detail="Host not found")

        return [
            {
                "host_id": host.id,
                "scan_id": host.scan_id,
                "ip_address": host.ip_address,
                "risk_score": host.risk_score,
                "risk_level": host.risk_level,
                "ml_priority_score": host.ml_priority_score,
                "ml_priority_level": host.ml_priority_level,
                "ports": [finding.port for finding in host.findings]
            }
            for host in hosts
        ]
    finally:
        db.close()


@app.get("/hosts/{ip}/trend")
def get_host_trend(ip: str):
    db = SessionLocal()
    try:
        hosts = (
            db.query(models.Host)
            .filter(models.Host.ip_address == ip)
            .order_by(models.Host.scan_id.asc())
            .all()
        )

        if len(hosts) < 2:
            raise HTTPException(status_code=400, detail="At least two scans are required for trend analysis")

        previous_host = hosts[-2]
        current_host = hosts[-1]

        return compare_host_snapshots(previous_host, current_host)
    finally:
        db.close()



@app.get("/scans/{scan_id}/summary")
def get_scan_summary(scan_id: int):
    db = SessionLocal()
    try:
        scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()

        if not scan:
            raise HTTPException(status_code=404, detail="Scan not found")

        hosts = scan.hosts
        total_hosts = len(hosts)
        high_risk_hosts = sum(1 for h in hosts if h.risk_level == "high")
        medium_risk_hosts = sum(1 for h in hosts if h.risk_level == "medium")
        low_risk_hosts = sum(1 for h in hosts if h.risk_level == "low")

        total_findings = sum(len(h.findings) for h in hosts)
        total_open_ports = total_findings

        return {
            "scan_id": scan.id,
            "target": scan.target,
            "created_at": scan.created_at,
            "hosts_scanned": scan.hosts_scanned,
            "open_ports_found": scan.open_ports_found,
            "total_hosts_in_db_for_scan": total_hosts,
            "risk_breakdown": {
                "high": high_risk_hosts,
                "medium": medium_risk_hosts,
                "low": low_risk_hosts
            },
            "total_open_ports": total_open_ports
        }
    finally:
        db.close()

import time
from sqlalchemy.exc import OperationalError

@app.on_event("startup")
def startup_create_tables():
    for attempt in range(10):
        try:
            models.Base.metadata.create_all(bind=engine)
            print("Database tables ready.")
            return
        except OperationalError:
            print(f"Database not ready yet, retrying... ({attempt + 1}/10)")
            time.sleep(2)

    raise RuntimeError("Could not connect to the database after multiple attempts.")


