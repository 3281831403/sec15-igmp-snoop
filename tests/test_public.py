"""Public smoke tests for the IGMP snooping exercise."""

from __future__ import annotations

import pytest

from igmpsnoop import (
    OPERATIONS,
    POLICIES,
    ROLES,
    STAGES,
    apply_event,
    elect_querier,
    memberships,
    parse_bridge,
    profile,
    run_event,
)

PORTS = [
    {"port": "p1", "role": "access", "vlan": 10},
    {"port": "p2", "role": "access", "vlan": 10},
    {"port": "p3", "role": "access", "vlan": 20},
    {"port": "up1", "role": "uplink", "vlan": 10},
]
ROUTERS = [{"port": "up1", "address": "10.9.0.2", "priority": 10}]
GROUPS = [{"group": "239.1.1.1", "port": "p1"}]


def bridge(ports=None, routers=None, groups=None, domain="bridge.lab.example"):
    return {
        "domain": domain,
        "bridge": "10.9.0.1",
        "ports": list(PORTS if ports is None else ports),
        "router_ports": list(ROUTERS if routers is None else routers),
        "groups": list(GROUPS if groups is None else groups),
    }


def event(operation="join", group="239.1.1.1", port="p2"):
    return {"operation": operation, "group": group, "port": port}


def test_bridge_budget_and_tables():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["operations"] == list(OPERATIONS)
    assert prof["roles"] == list(ROLES)
    assert prof["policies"] == list(POLICIES)
    assert prof["max_vlan"] == 4094 and prof["max_group_first_octet"] == 239
    state = parse_bridge(bridge())
    assert state["order"] == ["p1", "p2", "p3", "up1"]
    assert state["ports"]["up1"]["role"] == "uplink"
    assert memberships(state) == {"239.1.1.1": ["p1"]}
    for bad in (
        bridge(ports=[{"port": "p1", "role": "access", "vlan": 4095}]),
        bridge(ports=[{"port": "p1", "role": "access", "vlan": 0}]),
        bridge(ports=[{"port": "p1", "role": "access", "vlan": 10},
                      {"port": "p1", "role": "access", "vlan": 10}]),
        bridge(ports=[{"port": "p1", "role": "mirror", "vlan": 10}]),
        bridge(ports=[{"port": "p1", "role": "access", "vlan": 10}]),
        bridge(routers=[{"port": "p1", "address": "10.9.0.2", "priority": 10}]),
        bridge(routers=[{"port": "up1", "address": "10.9.0.2", "priority": 256}]),
        bridge(groups=[{"group": "232.1.1.1", "port": "p1"}]),
        bridge(groups=[{"group": "239.1.1.1", "port": "up1"}]),
        dict(bridge(), extra=1),
        bridge(domain="BRIDGE.lab.example"),
    ):
        with pytest.raises(ValueError):
            parse_bridge(bad)


def test_querier_is_lowest_address():
    two = bridge(
        ports=PORTS + [{"port": "up2", "role": "uplink", "vlan": 10}],
        routers=[
            {"port": "up1", "address": "10.9.0.2", "priority": 200},
            {"port": "up2", "address": "10.9.0.9", "priority": 1},
        ],
    )
    assert elect_querier(parse_bridge(two)) == {"port": "up1", "address": "10.9.0.2"}
    lonely = bridge(routers=[{"port": "up1", "address": "10.9.0.7", "priority": 5}])
    assert elect_querier(parse_bridge(lonely))["address"] == "10.9.0.7"
    quiet = bridge(routers=[])
    assert elect_querier(parse_bridge(quiet)) == {"port": "", "address": ""}
    with pytest.raises(ValueError):
        parse_bridge(bridge(routers=[
            {"port": "up1", "address": "10.9.0.2", "priority": 10},
            {"port": "up1", "address": "10.9.0.2", "priority": 11},
        ]))


def test_join_is_idempotent_and_fans_out():
    state = parse_bridge(bridge())
    added = apply_event(state, event())
    assert added["fault"] == "" and added["before"] == ["p1"]
    assert added["after"] == ["p1", "p2"] and added["suppress"] is False
    again = apply_event(state, event(port="p1"))
    assert again["suppress"] is True and again["after"] == ["p1"]
    out = run_event(bridge(), event())
    assert out["state"] == "applied" and out["suppress"] is True
    assert out["forward"] == ["p1"] and out["querier"] == "10.9.0.2"
    assert out["stages"] == list(STAGES) and out["fast_leave"] is False
    with pytest.raises(ValueError):
        apply_event(state, event(operation="query"))
    with pytest.raises(ValueError):
        apply_event(state, event(port="up1"))
    with pytest.raises(ValueError):
        apply_event(state, event(port="p9"))


def test_fast_leave_needs_a_single_member():
    multi = bridge(groups=[{"group": "239.1.1.1", "port": "p1"},
                           {"group": "239.1.1.1", "port": "p2"}])
    strict = run_event(multi, event("leave", port="p1"))
    assert strict["state"] == "rejected" and strict["stage"] == "membership"
    assert strict["reason"] == "fast_leave" and strict["stages"] == list(STAGES[:3])
    loose = run_event(multi, event("leave", port="p1"), policy="loose")
    assert loose["state"] == "applied" and loose["reason"] == "marked"
    assert loose["fast_leave"] is True and loose["forward"] == ["p2", "up1"]
    single = bridge(groups=[{"group": "239.2.2.2", "port": "p3"}])
    out = run_event(single, event("leave", group="239.2.2.2", port="p3"))
    assert out["state"] == "applied" and out["forward"] == ["up1"]
    assert out["reason"] == "" and out["fast_leave"] is True
    with pytest.raises(ValueError):
        run_event(single, event("leave", group="239.2.2.2", port="p3"), policy="open")


def test_suppression_controls_the_uplink_fanout():
    out = run_event(bridge(), event())
    assert out["suppress"] is True and out["forward"] == ["p1"]
    quiet = bridge(routers=[])
    plain = run_event(quiet, event())
    assert plain["suppress"] is False
    assert plain["forward"] == ["p1", "up1"] and plain["querier"] == ""
    unknown = run_event(bridge(), event("leave", port="p2"))
    assert unknown["state"] == "rejected" and unknown["reason"] == "leave_unknown"
    assert unknown["stage"] == "membership" and unknown["stages"] == list(STAGES[:3])
    assert unknown["forward"] == [] and unknown["group"] == "" and unknown["port"] == ""
    assert unknown["suppress"] is False and unknown["querier"] == "" and unknown["policy"] == ""