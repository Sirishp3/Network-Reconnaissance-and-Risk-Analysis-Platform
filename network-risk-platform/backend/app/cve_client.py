import os
import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
API_KEY = os.getenv("NVD_API_KEY")


import os
import requests
from datetime import datetime

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
API_KEY = os.getenv("NVD_API_KEY")


def fetch_cves_by_keyword(keyword: str, limit: int = 5):
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": 20
    }

    headers = {
        "User-Agent": "network-risk-platform"
    }

    if API_KEY:
        headers["apiKey"] = API_KEY

    response = requests.get(
        NVD_API_URL,
        params=params,
        headers=headers,
        timeout=10
    )
    response.raise_for_status()

    data = response.json()
    results = []

    for item in data.get("vulnerabilities", []):
        cve = item["cve"]

        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        severity = None
        score = None
        metrics = cve.get("metrics", {})

        if "cvssMetricV31" in metrics:
            m = metrics["cvssMetricV31"][0]
            score = m["cvssData"]["baseScore"]
            severity = m["cvssData"]["baseSeverity"]
        elif "cvssMetricV30" in metrics:
            m = metrics["cvssMetricV30"][0]
            score = m["cvssData"]["baseScore"]
            severity = m["cvssData"]["baseSeverity"]
        elif "cvssMetricV2" in metrics:
            m = metrics["cvssMetricV2"][0]
            score = m["cvssData"]["baseScore"]
            severity = m.get("baseSeverity")

        published = cve.get("published", "")

        results.append({
            "cve_id": cve["id"],
            "severity": severity,
            "score": score,
            "published": published,
            "description": desc,
        })

    # Prefer CVEs with scores, then newer ones
    def sort_key(x):
        score = x["score"] if x["score"] is not None else -1
        published = x["published"] or ""
        return (score, published)

    results = sorted(results, key=sort_key, reverse=True)

    return results[:limit]