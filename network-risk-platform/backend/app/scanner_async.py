
import asyncio
import socket

SERVICE_MAP = {
    80: "http",
    443: "https",
    22: "ssh",
    3306: "mysql",
    5432: "postgresql",
    8080: "http"
}

async def check_port(host, port, timeout=1):
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout
        )

        service = SERVICE_MAP.get(port, "unknown")
        banner = None

        # Simple banner grab for HTTP services
        if service == "http":
            try:
                writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
                await writer.drain()
                data = await asyncio.wait_for(reader.read(100), timeout=1)
                banner = data.decode(errors="ignore").strip()
            except:
                pass

        writer.close()
        await writer.wait_closed()

        return {
            "host": host,
            "port": port,
            "status": "open",
            "service": service,
            "banner": banner
        }

    except:
        return None


async def scan_ports(host, ports):
    tasks = [check_port(host, p) for p in ports]
    results = await asyncio.gather(*tasks)

    return [r for r in results if r is not None]