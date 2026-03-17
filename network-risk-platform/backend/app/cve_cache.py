from datetime import datetime, timedelta
from typing import List, Dict

from app.database import SessionLocal
from app import models


CACHE_TTL_HOURS = 24


def get_cached_cves(keyword: str) -> List[Dict]:
    db = SessionLocal()
    try:
        cutoff = datetime.utcnow() - timedelta(hours=CACHE_TTL_HOURS)

        rows = (
            db.query(models.CVECache)
            .filter(models.CVECache.keyword == keyword)
            .filter(models.CVECache.fetched_at >= cutoff)
            .all()
        )

        return [
            {
                "cve_id": row.cve_id,
                "severity": row.severity,
                "score": row.score,
                "published": row.published,
                "description": row.description,
            }
            for row in rows
        ]
    finally:
        db.close()


def store_cached_cves(keyword: str, cves: List[Dict]) -> None:
    db = SessionLocal()
    try:
        for cve in cves:
            row = models.CVECache(
                keyword=keyword,
                cve_id=cve.get("cve_id"),
                severity=cve.get("severity"),
                score=cve.get("score"),
                published=cve.get("published"),
                description=cve.get("description"),
            )
            db.add(row)

        db.commit()
    finally:
        db.close()