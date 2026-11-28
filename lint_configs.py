"""
lint_configs.py - checks the Cisco-style configs in configs/ against
Northlake's security rules.

Usage:  python lint_configs.py [folder]      (default folder: configs)

Prints one line per failure:   file:line: Rule N: message
Exits with code 1 if anything fails, 0 if every file is clean.

How it reads a config:
  A line that starts without a space begins a "section" (interface, line vty,
  router bgp, ip prefix-list ...). Indented lines below it belong to that
  section. Each rule looks only inside the sections it is about, so e.g. a
  uRPF line on one interface can never satisfy the rule for another.

Rules:
  1. CUSTOMER-SINGLE interfaces have strict uRPF (reachable-via rx).
  2. CUSTOMER-MULTI interfaces have an inbound access-group whose ACL exists.
     Loose uRPF (reachable-via any) does not count; strict uRPF is not allowed.
  3. No telnet in "transport input" (incl. "transport input all"),
     and no "ip http server".
  4. Every "line vty" section has an inbound access-class whose ACL exists.
  5. Every customer BGP neighbor has an inbound prefix-list that exists and
     does not permit 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (or anything
     inside them), or the default route 0.0.0.0/0. Documentation and
     benchmarking ranges are allowed on purpose.
"""

import ipaddress
import re
import sys
from pathlib import Path

BOGONS = [ipaddress.ip_network(n)
          for n in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]]
DEFAULT_ROUTE = ipaddress.ip_network("0.0.0.0/0")


# ---------------------------------------------------------------- parsing --

class Section:
    """A top-level config line plus the indented lines under it."""

    def __init__(self, line_no, text):
        self.line_no = line_no
        self.header = text.strip()
        self.body = []          # list of (line_no, stripped text)

    def find(self, pattern):
        """First body line matching the regex, as (line_no, match) or None."""
        for no, text in self.body:
            m = re.match(pattern, text)
            if m:
                return no, m
        return None

    def find_all(self, pattern):
        return [(no, m) for no, text in self.body
                if (m := re.match(pattern, text))]


def parse(path):
    sections = []
    current = None
    for no, raw in enumerate(path.read_text().splitlines(), start=1):
        line = raw.rstrip()
        if not line.strip() or line.strip().startswith("!"):
            continue
        if line[0] != " ":
            current = Section(no, line)
            sections.append(current)
        elif current is not None:
            current.body.append((no, line.strip()))
    return sections


def parse_prefix_lists(sections):
    """name -> list of entries sorted by seq: dict(seq, action, net, lo, hi, line)."""
    lists = {}
    pat = (r"ip prefix-list (\S+)(?: seq (\d+))? (permit|deny) (\S+)"
           r"(?: ge (\d+))?(?: le (\d+))?$")
    for s in sections:
        m = re.match(pat, s.header)
        if not m:
            continue
        name, seq, action, prefix, ge, le = m.groups()
        net = ipaddress.ip_network(prefix, strict=False)
        lo = int(ge) if ge else net.prefixlen
        hi = int(le) if le else (32 if ge else net.prefixlen)
        entries = lists.setdefault(name, [])
        entries.append({"seq": int(seq) if seq else 5 * (len(entries) + 1),
                        "action": action, "net": net, "lo": lo, "hi": hi,
                        "line": s.line_no})
    for entries in lists.values():
        entries.sort(key=lambda e: e["seq"])
    return lists


def acl_names(sections):
    names = set()
    for s in sections:
        m = re.match(r"ip access-list (?:standard|extended) (\S+)", s.header)
        if m:
            names.add(m.group(1))
        m = re.match(r"access-list (\S+) ", s.header)   # numbered ACLs
        if m:
            names.add(m.group(1))
    return names


# -------------------------------------------------------- prefix-list math --

def entry_matches(entry, prefix):
    return (prefix.subnet_of(entry["net"])
            and entry["lo"] <= prefix.prefixlen <= entry["hi"])


def prefix_list_permits(entries, prefix):
    """Cisco semantics: first matching entry wins; no match means deny."""
    for e in entries:
        if entry_matches(e, prefix):
            return e["action"] == "permit", e
    return False, None


def bogon_leaks(entries):
    """Return (bogon, example prefix, entry) for each bogon the list lets in."""
    leaks = []
    permitted, entry = prefix_list_permits(entries, DEFAULT_ROUTE)
    if permitted:
        leaks.append((DEFAULT_ROUTE, DEFAULT_ROUTE, entry))
    for bogon in BOGONS:
        # Build candidate prefixes inside the bogon that each permit entry
        # could match, then run the whole list (so earlier denies count).
        for e in entries:
            if e["action"] != "permit" or not e["net"].overlaps(bogon):
                continue
            base = e["net"] if e["net"].subnet_of(bogon) else bogon
            lo = max(e["lo"], base.prefixlen)
            hit = None
            for length in range(lo, e["hi"] + 1):
                cand = ipaddress.ip_network(f"{base.network_address}/{length}")
                ok, matched = prefix_list_permits(entries, cand)
                if ok:
                    hit = (bogon, cand, matched)
                    break
            if hit:
                leaks.append(hit)
                break
    return leaks


# ------------------------------------------------------------------ rules --

def check_file(path):
    sections = parse(path)
    failures = []           # (line_no, rule, message)
    acls = acl_names(sections)
    prefix_lists = parse_prefix_lists(sections)
    customer_subnets = []

    def fail(line_no, rule, msg):
        failures.append((line_no, rule, msg))

    # Rules 1 and 2: customer interfaces
    for s in sections:
        if not s.header.startswith("interface "):
            continue
        desc = s.find(r"description (.*)")
        tag = desc[1].group(1) if desc else ""
        if "CUSTOMER-" not in tag:
            continue
        addr = s.find(r"ip address (\S+) (\S+)")
        if addr:
            customer_subnets.append(ipaddress.ip_network(
                f"{addr[1].group(1)}/{addr[1].group(2)}", strict=False))
        name = s.header.split(None, 1)[1]
        strict = s.find(r"ip verify unicast (?:source )?reachable-via rx\b")
        loose = s.find(r"ip verify unicast (?:source )?reachable-via any\b")

        if "CUSTOMER-SINGLE" in tag:
            if not strict:
                fail(s.line_no, 1, f"{name} is CUSTOMER-SINGLE but has no strict "
                                   "uRPF (ip verify unicast source reachable-via rx)")
        elif "CUSTOMER-MULTI" in tag:
            group = s.find(r"ip access-group (\S+) in$")
            if not group:
                extra = " (loose uRPF alone does not count)" if loose else ""
                fail(s.line_no, 2, f"{name} is CUSTOMER-MULTI but has no inbound "
                                   f"access-group{extra}")
            elif group[1].group(1) not in acls:
                fail(group[0], 2, f"{name} uses access-group {group[1].group(1)}, "
                                  "which is not defined")
            if strict:
                fail(strict[0], 2, f"{name} is CUSTOMER-MULTI but has strict uRPF, "
                                   "which drops legitimate asymmetric traffic")

    # Rule 3 (http) and Rules 3/4 (vty lines)
    for s in sections:
        if re.match(r"ip http server\b", s.header):
            fail(s.line_no, 3, "ip http server is enabled")
        if not s.header.startswith("line "):
            continue
        for no, m in s.find_all(r"transport input (.*)"):
            words = m.group(1).split()
            if "telnet" in words or "all" in words:
                fail(no, 3, f"'{s.header}' allows telnet "
                            f"(transport input {m.group(1)})")
        if s.header.startswith("line vty"):
            ac = s.find(r"access-class (\S+) in\b")
            if not ac:
                fail(s.line_no, 4, f"'{s.header}' has no inbound access-class")
            elif ac[1].group(1) not in acls:
                fail(ac[0], 4, f"'{s.header}' uses access-class {ac[1].group(1)}, "
                               "which is not defined")

    # Rule 5: customer BGP neighbors
    for s in sections:
        if not s.header.startswith("router bgp"):
            continue
        neighbors = {}      # ip -> {"line", "desc", "plist"}
        for no, text in s.body:
            m = re.match(r"neighbor (\S+) (.*)", text)
            if not m:
                continue
            ip, rest = m.groups()
            n = neighbors.setdefault(ip, {"line": no, "desc": "", "plist": None})
            if rest.startswith("description "):
                n["desc"] = rest[len("description "):]
            pm = re.match(r"prefix-list (\S+) in$", rest)
            if pm:
                n["plist"] = (no, pm.group(1))

        for ip, n in neighbors.items():
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue        # peer-group names are not checked here
            is_customer = ("CUSTOMER-" in n["desc"]
                           or any(addr in sub for sub in customer_subnets))
            if not is_customer:
                continue
            if not n["plist"]:
                fail(n["line"], 5, f"customer neighbor {ip} has no inbound "
                                   "prefix-list")
                continue
            pl_line, pl_name = n["plist"]
            if pl_name not in prefix_lists:
                fail(pl_line, 5, f"neighbor {ip} uses prefix-list {pl_name}, "
                                 "which is not defined (IOS would permit everything)")
                continue
            for bogon, example, entry in bogon_leaks(prefix_lists[pl_name]):
                what = ("the default route 0.0.0.0/0" if bogon == DEFAULT_ROUTE
                        else f"{example}, inside {bogon}")
                fail(entry["line"], 5, f"prefix-list {pl_name} (neighbor {ip}) "
                                       f"permits {what}")
    return sorted(failures)


def main():
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else \
        Path(__file__).resolve().parent / "configs"
    files = sorted(folder.glob("*.cfg"))
    if not files:
        print(f"No .cfg files found in {folder}")
        sys.exit(1)

    total = 0
    for path in files:
        for line_no, rule, msg in check_file(path):
            print(f"{folder.name}/{path.name}:{line_no}: Rule {rule}: {msg}")
            total += 1

    print(f"\n{len(files)} files checked, {total} failure(s)")
    sys.exit(1 if total else 0)


if __name__ == "__main__":
    main()
