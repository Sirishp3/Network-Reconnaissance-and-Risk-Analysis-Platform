import re
from typing import Optional


def extract_version_from_banner(banner: Optional[str]) -> Optional[str]:
    if not banner:
        return None

    patterns = [
        r"OpenSSH[_/ -]?(\d+(?:\.\d+)+)",
        r"nginx[/ ](\d+(?:\.\d+)+)",
        r"Apache[/ ](\d+(?:\.\d+)+)",
        r"PostgreSQL[/ ](\d+(?:\.\d+)+)",
        r"MySQL[/ ](\d+(?:\.\d+)+)",
    ]

    for pattern in patterns:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            return match.group(1)

    return None


def finding_to_cpe(service: str, banner: Optional[str]) -> Optional[str]:
    version = extract_version_from_banner(banner)

    if service == "ssh" and version:
        return f"cpe:2.3:a:openbsd:openssh:{version}:*:*:*:*:*:*:*"

    if service == "http" and banner:
        if "nginx" in banner.lower() and version:
            return f"cpe:2.3:a:f5:nginx:{version}:*:*:*:*:*:*:*"
        if "apache" in banner.lower() and version:
            return f"cpe:2.3:a:apache:http_server:{version}:*:*:*:*:*:*:*"

    if service == "postgresql" and version:
        return f"cpe:2.3:a:postgresql:postgresql:{version}:*:*:*:*:*:*:*"

    if service == "mysql" and version:
        return f"cpe:2.3:a:mysql:mysql:{version}:*:*:*:*:*:*:*"

    return None