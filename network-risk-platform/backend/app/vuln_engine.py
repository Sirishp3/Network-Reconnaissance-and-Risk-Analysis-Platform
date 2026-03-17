from typing import List, Dict

from app.cve_client import fetch_cves_by_keyword
from app.cve_cache import get_cached_cves, store_cached_cves


def enrich_findings_with_cves(findings: List[Dict]) -> List[Dict]:
    enriched = []

    for finding in findings:
        item = finding.copy()
        keyword = finding["service"]

        if keyword == "unknown":
            item["cves"] = []
            enriched.append(item)
            continue

        cached = get_cached_cves(keyword)
        if cached:
            item["cves"] = cached
            item["cve_source"] = "cache"
            enriched.append(item)
            continue

        try:
            cves = fetch_cves_by_keyword(keyword)
            item["cves"] = cves
            item["cve_source"] = "live"

            if cves:
                store_cached_cves(keyword, cves)

        except Exception as e:
            item["cves"] = []
            item["cve_lookup_error"] = str(e)

        enriched.append(item)

    return enriched