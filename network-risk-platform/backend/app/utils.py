from typing import List


def parse_ports(port_str: str) -> List[int]:
    ports = set()

    for part in port_str.split(","):
        part = part.strip()
        if not part:
            continue

        if "-" in part:
            start_str, end_str = part.split("-", 1)
            start = int(start_str)
            end = int(end_str)

            if start > end:
                raise ValueError(f"Invalid port range: {part}")

            for port in range(start, end + 1):
                if 1 <= port <= 65535:
                    ports.add(port)
                else:
                    raise ValueError(f"Port out of range: {port}")
        else:
            port = int(part)
            if 1 <= port <= 65535:
                ports.add(port)
            else:
                raise ValueError(f"Port out of range: {port}")

    return sorted(ports)