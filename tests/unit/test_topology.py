"""Static checks on lab/topology.yaml (no privileges needed)."""
import ipaddress

from lab.topology import LAB_RANGES, load


def test_topology_is_valid():
    assert load().validate() == []


def test_every_address_is_in_lab_scope():
    topo = load()
    for host in topo.hosts:
        for _if, iface in topo.addresses(host):
            assert any(iface.ip in r for r in LAB_RANGES), f"{host} {iface} out of scope"


def test_lab_ranges_are_not_routable_on_the_internet():
    # Documentation (RFC 5737) and private (RFC 1918) ranges only.
    for net in LAB_RANGES:
        assert net.is_private or net.subnet_of(ipaddress.ip_network("198.51.100.0/24")) \
            or net.subnet_of(ipaddress.ip_network("203.0.113.0/24")), net


def test_firewall_is_the_only_path_between_zones():
    topo = load()
    fw_peers = {spec["peer"] for spec in topo.hosts["fw"]["ifaces"].values()}
    # DMZ host hangs directly off the firewall; the LAN switch only connects LAN hosts and fw.
    assert "dmz-web:eth0" in fw_peers
    lan_members = {h for h, s in topo.hosts.items()
                   for i in s["ifaces"].values() if i["peer"] == "sw-lan"}
    assert lan_members == {"fw", "lan-ws", "lan-db"}
    inet_members = {h for h, s in topo.hosts.items()
                    for i in s["ifaces"].values() if i["peer"] == "sw-inet"}
    assert "fw" not in inet_members, "fw WAN must sit behind the ISP router"


def test_zones_assigned():
    topo = load()
    for host, spec in topo.hosts.items():
        assert spec.get("zone") in {"wan", "dmz", "lan", "fw"}, host
    for ifname, spec in topo.hosts["fw"]["ifaces"].items():
        assert spec.get("zone") in {"wan", "dmz", "lan"}, ifname


def test_bad_topology_is_rejected():
    topo = load()
    topo.hosts["dmz-web"]["ifaces"]["eth0"]["addrs"] = ["8.8.8.8/24"]
    errors = topo.validate()
    assert any("outside the lab ranges" in e for e in errors)
