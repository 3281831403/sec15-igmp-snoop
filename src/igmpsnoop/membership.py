"""IGMP snooping membership, querier election and report suppression."""

from __future__ import annotations

ERROR = "invalid igmp snoop event"
STAGES = ("config", "querier", "membership", "suppress", "emit")
OPERATIONS = ("join", "leave")
ROLES = ("access", "uplink")
POLICIES = ("strict", "loose")
DEFAULT_POLICY = "strict"
MAX_PORTS = 16
MAX_ROUTERS = 8
MAX_GROUPS = 16
MAX_VLAN = 4094
MAX_NAME = 16
MAX_DOMAIN = 253
MAX_DOMAIN_LABELS = 4
GROUP_FIRST = 239
MAX_PRIORITY = 255
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _name(value):
    text = _text(value, MAX_NAME)
    if text[0] == "-" or text[-1] == "-":
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def _domain(value):
    text = _text(value, MAX_DOMAIN)
    labels = text.split(".")
    if not 2 <= len(labels) <= MAX_DOMAIN_LABELS:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
    return text


def _ipv4(value, multicast=False):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    for part in parts:
        if not 1 <= len(part) <= 3 or not part.isdigit():
            raise ValueError(ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(ERROR)
        if int(part) > 255:
            raise ValueError(ERROR)
    first = int(parts[0])
    if multicast and not 224 <= first <= 239:
        raise ValueError(ERROR)
    if not multicast and not 1 <= first <= 223:
        raise ValueError(ERROR)
    return value


def _ip_int(value):
    total = 0
    for part in value.split("."):
        total = total * 256 + int(part)
    return total


def _group(value):
    text = _ipv4(value, multicast=True)
    if int(text.split(".")[0]) != GROUP_FIRST:
        raise ValueError(ERROR)
    return text


def profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the stage order and the table budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "operations": list(OPERATIONS),
        "roles": list(ROLES),
        "max_ports": MAX_PORTS,
        "max_group_first_octet": GROUP_FIRST,
        "max_vlan": MAX_VLAN,
    }


def parse_bridge(document):
    """Validate one snooping bridge document and freeze its tables."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"domain", "bridge", "ports", "router_ports", "groups"}:
        raise ValueError(ERROR)
    domain = _domain(document["domain"])
    bridge = _ipv4(document["bridge"])
    ports = document["ports"]
    if not isinstance(ports, list) or not 1 <= len(ports) <= MAX_PORTS:
        raise ValueError(ERROR)
    table = {}
    order = []
    for entry in ports:
        if not isinstance(entry, dict) or set(entry) != {"port", "role", "vlan"}:
            raise ValueError(ERROR)
        name = _name(entry["port"])
        if name in table:
            raise ValueError(ERROR)
        role = entry["role"]
        if role not in ROLES:
            raise ValueError(ERROR)
        table[name] = {"role": role, "vlan": _count(entry["vlan"], 1, MAX_VLAN)}
        order.append(name)
    if not any(table[name]["role"] == "uplink" for name in order):
        raise ValueError(ERROR)
    routers = document["router_ports"]
    if not isinstance(routers, list) or len(routers) > MAX_ROUTERS:
        raise ValueError(ERROR)
    frozen_routers = []
    addresses = set()
    for entry in routers:
        if not isinstance(entry, dict) or set(entry) != {"port", "address", "priority"}:
            raise ValueError(ERROR)
        name = _name(entry["port"])
        if name not in table or table[name]["role"] != "uplink":
            raise ValueError(ERROR)
        address = _ipv4(entry["address"])
        if address in addresses:
            raise ValueError(ERROR)
        addresses.add(address)
        frozen_routers.append(
            {"port": name, "address": address, "priority": _count(entry["priority"], 0, MAX_PRIORITY)}
        )
    groups = document["groups"]
    if not isinstance(groups, list) or len(groups) > MAX_GROUPS:
        raise ValueError(ERROR)
    frozen_groups = []
    for entry in groups:
        if not isinstance(entry, dict) or set(entry) != {"group", "port"}:
            raise ValueError(ERROR)
        port = _name(entry["port"])
        if port not in table or table[port]["role"] != "access":
            raise ValueError(ERROR)
        frozen_groups.append({"group": _group(entry["group"]), "port": port})
    return {
        "domain": domain,
        "bridge": bridge,
        "ports": {name: dict(table[name]) for name in order},
        "order": list(order),
        "router_ports": frozen_routers,
        "groups": frozen_groups,
    }


def elect_querier(state):
    """Elect the IGMP querier as the lowest router address on the bridge."""
    if not state["router_ports"]:
        return {"port": "", "address": ""}
    chosen = min(state["router_ports"], key=lambda item: _ip_int(item["address"]))
    return {"port": chosen["port"], "address": chosen["address"]}


def memberships(state):
    """Report the current member ports of every group, sorted."""
    table = {}
    for entry in state["groups"]:
        table.setdefault(entry["group"], set()).add(entry["port"])
    return {group: sorted(ports) for group, ports in sorted(table.items())}


def _members(state, group):
    return sorted({entry["port"] for entry in state["groups"] if entry["group"] == group})


def _uplinks(state):
    return sorted(name for name in state["order"] if state["ports"][name]["role"] == "uplink")


def apply_event(state, request):
    """Project one join or leave onto the membership table, without policy."""
    if not isinstance(request, dict):
        raise ValueError(ERROR)
    if set(request) != {"operation", "group", "port"}:
        raise ValueError(ERROR)
    operation = request["operation"]
    if operation not in OPERATIONS:
        raise ValueError(ERROR)
    group = _group(request["group"])
    port = _name(request["port"])
    if port not in state["ports"]:
        raise ValueError(ERROR)
    if state["ports"][port]["role"] != "access":
        raise ValueError(ERROR)
    members = _members(state, group)
    result = {
        "fault": "",
        "operation": operation,
        "group": group,
        "port": port,
        "before": list(members),
        "after": list(members),
        "fast_leave": False,
        "suppress": False,
    }
    if operation == "join":
        if port in members:
            result["suppress"] = True
            return result
        result["after"] = sorted(set(members) | {port})
        return result
    if port not in members:
        return dict(result, fault="absent")
    result["fast_leave"] = True
    result["after"] = [item for item in members if item != port]
    return result


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "operation": "",
        "group": "",
        "port": "",
        "forward": [],
        "suppress": False,
        "querier": "",
        "fast_leave": False,
        "policy": "",
    }


def run_event(document, request, policy=DEFAULT_POLICY):
    """Walk config, querier, membership, suppress and emit for one event."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        state = parse_bridge(document)
    except (ValueError, TypeError):
        return _reject("config", "bridge_document")
    querier = elect_querier(state)
    info = apply_event(state, request)
    if info["fault"] == "absent":
        return _reject("membership", "leave_unknown")
    members = info["before"]
    if info["operation"] == "leave" and len(members) > 1 and info["fast_leave"] and policy == "strict":
        return _reject("membership", "fast_leave")
    suppress = (
        info["operation"] == "join"
        and bool(members)
        and bool(querier["address"])
    )
    forward = [item for item in info["after"] if item != info["port"]]
    if not suppress:
        forward = sorted(set(forward) | set(_uplinks(state)))
    return {
        "state": "applied",
        "stage": "emit",
        "reason": "marked" if info["operation"] == "leave" and len(members) > 1 else "",
        "stages": list(STAGES),
        "operation": info["operation"],
        "group": info["group"],
        "port": info["port"],
        "forward": forward,
        "suppress": suppress,
        "querier": querier["address"],
        "fast_leave": info["fast_leave"],
        "policy": policy,
    }