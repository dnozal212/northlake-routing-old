"""
generate_configs.py - writes 6 synthetic Cisco IOS-style router configs,
one per Northlake site, into the configs/ folder.

Customer AS numbers and prefixes come from roas.csv (made by
generate_data.py), so configs and CSVs describe the same customers:
customer i uses AS(64512 + i) and sits at site i // 10.

Addressing:
  10.<site>.<n>.0/31   point-to-point links only (Northlake side .0, peer .1)
  203.0.113.<site>/32  router loopbacks (Northlake infrastructure /24)
  203.0.113.128/25     NOC / management network allowed on the vty lines

Each config is clean except for the problems planted in PLANTED below.
Output is deterministic: no randomness, so re-runs give identical files.
"""

import csv
import ipaddress
from pathlib import Path

BASE = Path(__file__).resolve().parent
CONFIG_DIR = BASE / "configs"

NORTHLAKE_AS = 64500
CUSTOMER_AS_START = 64512
CUSTOMERS_PER_SITE = 10
SITES = ["north", "south", "east", "west", "central", "harbor"]
TRANSIT_AS = [65100, 65200, 65100, 65200, 65100, 65200]  # two upstreams

# Planted problems: site index -> (problem type, which customer slot or None).
# Slot = position of the customer at that site (0-9).
#
# All planted problems have been fixed, so this is empty and every config
# passes lint_configs.py. To re-plant them for testing, restore:
#   1: ("no_urpf", 0),          # south: CUSTOMER-SINGLE without uRPF
#   2: ("telnet", None),        # east: telnet allowed on vty lines
#   3: ("no_acl", 2),           # west: CUSTOMER-MULTI without access-group
#   4: ("http_server", None),   # central: ip http server enabled
#   5: ("no_prefix_list", 4),   # harbor: customer BGP neighbor, no prefix-list
PLANTED = {}


def is_multi(slot):
    """Every third customer is multihomed (slots 2, 5, 8 at each site)."""
    return slot % 3 == 2


def load_customer_roas():
    """origin AS -> list of (network, max_length) from roas.csv."""
    roas = {}
    with open(BASE / "roas.csv", newline="") as f:
        for row in csv.DictReader(f):
            asn = int(row["origin_as"])
            roas.setdefault(asn, []).append(
                (ipaddress.ip_network(row["prefix"]), int(row["max_length"])))
    return roas


def mask(net):
    return f"{net.network_address} {net.netmask}"


def wildcard(net):
    return f"{net.network_address} {net.hostmask}"


def build_config(site_idx, roas):
    name = SITES[site_idx]
    problem, bad_slot = PLANTED.get(site_idx, (None, None))
    hostname = f"nl-{name}-rtr1"
    loopback = f"203.0.113.{site_idx + 1}"
    transit_as = TRANSIT_AS[site_idx]
    transit_local = f"10.{site_idx}.255.0"
    transit_peer = f"10.{site_idx}.255.1"

    out = []
    w = out.append

    # ---------------- Management ----------------
    w(f"! {hostname} - Northlake Fiber, site {name.upper()} (synthetic config)")
    w("!")
    w(f"hostname {hostname}")
    w("!")
    w("service password-encryption")
    w("ip domain name northlake.example")
    w("ip ssh version 2")
    w("!")
    if problem == "http_server":
        w("ip http server")
        w("ip http secure-server")
    else:
        w("no ip http server")
        w("no ip http secure-server")
    w("!")
    w("ip access-list standard MGMT-ACCESS")
    w(" permit 203.0.113.128 0.0.0.127")
    w(" deny   any log")
    w("!")

    # ---------------- Interfaces ----------------
    w("interface Loopback0")
    w(" description ROUTER-ID")
    w(f" ip address {loopback} 255.255.255.255")
    w("!")
    w("interface GigabitEthernet0/0/0")
    w(f" description TRANSIT AS{transit_as}")
    w(f" ip address {transit_local} 255.255.255.254")
    w(" no ip redirects")
    w(" no ip proxy-arp")
    w("!")

    customers = []   # (slot, asn, peer_ip, multi, nets_with_maxlen)
    acls = []
    for slot in range(CUSTOMERS_PER_SITE):
        cust_idx = site_idx * CUSTOMERS_PER_SITE + slot
        asn = CUSTOMER_AS_START + cust_idx
        multi = is_multi(slot)
        tag = "CUSTOMER-MULTI" if multi else "CUSTOMER-SINGLE"
        local_ip = f"10.{site_idx}.{slot}.0"
        peer_ip = f"10.{site_idx}.{slot}.1"
        nets = sorted(roas[asn], key=lambda x: (x[0].prefixlen, x[0]))
        customers.append((slot, asn, peer_ip, multi, nets))

        w(f"interface GigabitEthernet0/1/{slot}")
        w(f" description {tag} AS{asn}")
        w(f" ip address {local_ip} 255.255.255.254")
        if multi:
            if not (problem == "no_acl" and slot == bad_slot):
                w(f" ip access-group CUST-AS{asn}-IN in")
            acls.append((asn, local_ip, peer_ip, nets))
        else:
            if not (problem == "no_urpf" and slot == bad_slot):
                w(" ip verify unicast source reachable-via rx")
        w(" no ip redirects")
        w(" no ip proxy-arp")
        w("!")

    # ---------------- Anti-spoofing ACLs for multihomed customers --------
    for asn, local_ip, peer_ip, nets in acls:
        w(f"ip access-list extended CUST-AS{asn}-IN")
        w(f" remark Sources allowed from AS{asn}: link address + own prefixes")
        w(f" permit ip host {peer_ip} host {local_ip}")
        # Only the widest prefixes are needed; a /24 inside the /22 is covered.
        widest = [n for n, _ in nets
                  if not any(n != o and n.subnet_of(o) for o, _ in nets)]
        for n in widest:
            w(f" permit ip {wildcard(n)} any")
        w(" deny   ip any any log")
        w("!")

    # ---------------- Prefix lists ----------------
    w("ip prefix-list NORTHLAKE-OUT seq 5 permit 198.18.0.0/18 le 24")
    w("ip prefix-list NORTHLAKE-OUT seq 10 permit 203.0.113.0/24")
    w("ip prefix-list NORTHLAKE-OUT seq 15 permit 198.19.0.0/16 le 24")
    w("!")
    for slot, asn, peer_ip, multi, nets in customers:
        seq = 5
        for n, max_len in nets:
            le = f" le {max_len}" if max_len > n.prefixlen else ""
            w(f"ip prefix-list CUST-AS{asn}-IN seq {seq} permit {n}{le}")
            seq += 5
    w("!")

    # Northlake aggregates are anchored to Null0 so the network statements
    # are always in the routing table.
    for net in ["198.18.0.0/20", "198.18.16.0/20", "198.18.32.0/24",
                "198.18.33.0/24", "203.0.113.0/24"]:
        w(f"ip route {mask(ipaddress.ip_network(net))} Null0 254")
    w("!")

    # ---------------- BGP ----------------
    w(f"router bgp {NORTHLAKE_AS}")
    w(f" bgp router-id {loopback}")
    w(" bgp log-neighbor-changes")
    w(f" neighbor {transit_peer} remote-as {transit_as}")
    w(f" neighbor {transit_peer} description TRANSIT AS{transit_as}")
    for slot, asn, peer_ip, multi, nets in customers:
        tag = "CUSTOMER-MULTI" if multi else "CUSTOMER-SINGLE"
        w(f" neighbor {peer_ip} remote-as {asn}")
        w(f" neighbor {peer_ip} description {tag} AS{asn}")
    w(" !")
    w(" address-family ipv4")
    for net in ["198.18.0.0/20", "198.18.16.0/20", "198.18.32.0/24",
                "198.18.33.0/24", "203.0.113.0/24"]:
        n = ipaddress.ip_network(net)
        w(f"  network {n.network_address} mask {n.netmask}")
    w(f"  neighbor {transit_peer} activate")
    w(f"  neighbor {transit_peer} prefix-list NORTHLAKE-OUT out")
    for slot, asn, peer_ip, multi, nets in customers:
        w(f"  neighbor {peer_ip} activate")
        if not (problem == "no_prefix_list" and slot == bad_slot):
            w(f"  neighbor {peer_ip} prefix-list CUST-AS{asn}-IN in")
        w(f"  neighbor {peer_ip} maximum-prefix 20")
    w(" exit-address-family")
    w("!")

    # ---------------- vty lines ----------------
    transport = "ssh telnet" if problem == "telnet" else "ssh"
    for rng in ["0 4", "5 15"]:
        w(f"line vty {rng}")
        w(" access-class MGMT-ACCESS in")
        w(" exec-timeout 10 0")
        w(" login local")
        w(f" transport input {transport}")
    w("!")
    w("end")
    return hostname, "\n".join(out) + "\n"


def describe(site_idx):
    problem, slot = PLANTED.get(site_idx, (None, None))
    if problem is None:
        return "no planted problems"
    if problem == "telnet":
        return "telnet allowed on vty lines (transport input ssh telnet)"
    if problem == "http_server":
        return "ip http server enabled"
    asn = CUSTOMER_AS_START + site_idx * CUSTOMERS_PER_SITE + slot
    intf = f"GigabitEthernet0/1/{slot}"
    if problem == "no_urpf":
        return f"CUSTOMER-SINGLE {intf} (AS{asn}) has no uRPF"
    if problem == "no_acl":
        return f"CUSTOMER-MULTI {intf} (AS{asn}) has no inbound access-group"
    return f"neighbor 10.{site_idx}.{slot}.1 (AS{asn}) has no inbound prefix-list"


def main():
    roas = load_customer_roas()
    CONFIG_DIR.mkdir(exist_ok=True)
    for i in range(len(SITES)):
        hostname, text = build_config(i, roas)
        (CONFIG_DIR / f"{hostname}.cfg").write_text(text)
        print(f"configs/{hostname}.cfg: {describe(i)}")


if __name__ == "__main__":
    main()
