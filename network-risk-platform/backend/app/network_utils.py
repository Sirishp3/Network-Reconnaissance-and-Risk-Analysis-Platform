import ipaddress
from typing import List


def expand_targets(target: str) -> List[str]:
    target = target.strip()

    try:
        ipaddress.ip_address(target)
        return [target]
    except ValueError:
        pass

    try:
        network = ipaddress.ip_network(target, strict=False)
        return [str(ip) for ip in network.hosts()]
    except ValueError:
        raise ValueError(f"Invalid target: {target}")