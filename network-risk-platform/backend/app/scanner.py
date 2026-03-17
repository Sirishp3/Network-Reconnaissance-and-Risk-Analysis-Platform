import asyncio
from typing import List, Dict, Optional

COMMON_PORTS = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    465: "smtps",
    587: "smtp-submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8000: "http-alt",
    8080: "http-alt",
    8081: "http-alt",
    8443: "https-alt",
    8888: "http-alt",
    27017: "mongodb",
}


def infer_service_from_banner(port: int, banner: Optional[str], default_service: str) -> str:
    if banner:
        banner_lower = banner.lower()

        if "http/" in banner_lower:
            return "http"
        if "ssh" in banner_lower:
            return "ssh"
        if "smtp" in banner_lower:
            return "smtp"
        if "ftp" in banner_lower:
            return "ftp"

    return default_service


async def try_banner_grab(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    port: int
) -> Optional[str]:
    try:
        if port in [21, 22, 25]:
            data = await asyncio.wait_for(reader.read(1024), timeout=1.0)
            return data.decode(errors="ignore").strip() or None

        if port in [80, 8000, 8080, 8081, 8888]:
            request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            writer.write(request)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(2048), timeout=1.5)
            if data:
                text = data.decode(errors="ignore")
                return "\n".join(text.splitlines()[:8])
            return None

        return None
    except Exception:
        return None


async def scan_port(host: str, port: int, timeout: float = 1.0) -> Dict:
    service = COMMON_PORTS.get(port, "unknown")

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout
        )

        banner = await try_banner_grab(reader, writer, port)
        service = infer_service_from_banner(port, banner, service)

        writer.close()
        await writer.wait_closed()

        return {
            "host": host,
            "port": port,
            "status": "open",
            "service": service,
            "banner": banner,
        }

    except Exception:
        return {
            "host": host,
            "port": port,
            "status": "closed",
            "service": service,
            "banner": None,
        }


async def scan_host(host: str, ports: List[int], timeout: float = 1.0) -> List[Dict]:
    tasks = [scan_port(host, port, timeout) for port in ports]
    return await asyncio.gather(*tasks)