"""
generate_data.py - builds sample RPKI test data for the Northlake Fiber prototype.

It writes two CSV files next to this script:

  roas.csv           - the ROAs (Route Origin Authorizations): which AS is
                       allowed to originate which prefix, and how specific
                       (max_length) announcements of it may be.
  announcements.csv  - the BGP routes we "see": a prefix, the AS that
                       originated it, and where it came from
                       (internet, northlake, or customer).

The random seed is fixed, so every run produces exactly the same files.
Only the Python standard library is used - nothing to install.
"""

import csv
import ipaddress
import random
from pathlib import Path

SEED = 64500
OUTPUT_DIR = Path(__file__).resolve().parent

# --- AS numbers ---------------------------------------------------------
NORTHLAKE_AS = 64500                  # given; see note in the summary below
CUSTOMER_AS_START = 64512             # private ASNs 64512-64571 for 60 customers
INTERNET_AS_RANGE = (65000, 65534)    # private ASNs for "other networks"

# --- Address plan (all inside documentation/benchmarking space) ---------
# 198.18.0.0/15 is split into three areas:
#   198.18.0.0/18   Northlake's own space
#   198.18.64.0/18 and 198.18.128.0/17   "the internet"
#   198.19.0.0/16   customer space (one /22 per customer)
NORTHLAKE_BLOCK = ipaddress.ip_network("198.18.0.0/18")
INTERNET_BLOCKS = [ipaddress.ip_network("198.18.64.0/18"),
                   ipaddress.ip_network("198.18.128.0/17")]
CUSTOMER_BLOCK = ipaddress.ip_network("198.19.0.0/16")

NUM_CUSTOMERS = 60

# How many internet announcements of each kind (135 total).
INTERNET_COUNTS = {
    "valid": 94,
    "wrong_origin": 14,   # ~10%: ROA exists, but a different AS announces it
    "too_long": 14,       # ~10%: announcement more specific than max_length
    "no_roa": 13,         # ~10%: no ROA covers the prefix at all
}


def main():
    rng = random.Random(SEED)
    roas = []           # rows: (prefix, max_length, origin_as)
    announcements = []  # rows: (prefix, origin_as, source)

    # ---------------- Northlake (all correct) ----------------
    # Two /20 aggregates, each with an exact-match ROA.
    for p in ["198.18.0.0/20", "198.18.16.0/20"]:
        roas.append((p, 20, NORTHLAKE_AS))
        announcements.append((p, NORTHLAKE_AS, "northlake"))
    # A /22 that may be split into /24s (max_length 24), with two /24s announced.
    roas.append(("198.18.32.0/22", 24, NORTHLAKE_AS))
    announcements.append(("198.18.32.0/24", NORTHLAKE_AS, "northlake"))
    announcements.append(("198.18.33.0/24", NORTHLAKE_AS, "northlake"))
    # One documentation /24 used for infrastructure.
    roas.append(("203.0.113.0/24", 24, NORTHLAKE_AS))
    announcements.append(("203.0.113.0/24", NORTHLAKE_AS, "northlake"))

    # ---------------- Customers (all correct except one) ----------------
    customer_22s = list(CUSTOMER_BLOCK.subnets(new_prefix=22))[:NUM_CUSTOMERS]
    broken_customer = rng.randrange(NUM_CUSTOMERS)

    for i, block in enumerate(customer_22s):
        asn = CUSTOMER_AS_START + i
        first_24 = str(next(block.subnets(new_prefix=24)))

        if i == broken_customer:
            # Formerly THE deliberate problem: the /22 ROA allows only the /22
            # (max_length 22), but the customer announces a /24 inside it.
            # Fixed per RFC 9319: keep the /22 ROA tight (do NOT widen its
            # max_length) and add a separate exact ROA for the announced /24.
            roas.append((str(block), 22, asn))
            roas.append((first_24, 24, asn))
            announcements.append((first_24, asn, "customer"))
        elif rng.random() < 0.5:
            # Announces the whole /22 with an exact-match ROA.
            roas.append((str(block), 22, asn))
            announcements.append((str(block), asn, "customer"))
        else:
            # ROA permits /24s, and the customer announces one /24.
            roas.append((str(block), 24, asn))
            announcements.append((first_24, asn, "customer"))

    # ---------------- Internet (mix of good and bad) ----------------
    free_24s = [n for b in INTERNET_BLOCKS for n in b.subnets(new_prefix=24)]
    # Add the two remaining documentation /24s to the internet pool.
    free_24s = ([ipaddress.ip_network("192.0.2.0/24"),
                 ipaddress.ip_network("198.51.100.0/24")] + free_24s)

    kinds = [k for k, n in INTERNET_COUNTS.items() for _ in range(n)]
    rng.shuffle(kinds)

    used_asns = set()

    def new_asn():
        while True:
            a = rng.randint(*INTERNET_AS_RANGE)
            if a not in used_asns:
                used_asns.add(a)
                return a

    pos = 0  # next unused /24 in free_24s
    for kind in kinds:
        if kind == "too_long":
            # Needs an aligned /23: ROA for the /23 with max_length 23,
            # but the network announces a /24 inside it.
            # Both halves of the /23 must be in our pool, so the /23 never
            # spills outside the allowed ranges (e.g. 198.51.100.0/24 -> /23).
            while True:
                net23 = free_24s[pos].supernet(new_prefix=23)
                if set(net23.subnets(new_prefix=24)) == set(free_24s[pos:pos + 2]):
                    break
                pos += 1  # skip one /24 to reach a usable /23
            pos += 2
            asn = new_asn()
            roas.append((str(net23), 23, asn))
            announced = list(net23.subnets(new_prefix=24))[rng.randrange(2)]
            announcements.append((str(announced), asn, "internet"))
            continue

        net = free_24s[pos]
        pos += 1
        asn = new_asn()
        if kind == "valid":
            roas.append((str(net), 24, asn))
            announcements.append((str(net), asn, "internet"))
        elif kind == "wrong_origin":
            hijacker = new_asn()
            roas.append((str(net), 24, asn))           # real owner
            announcements.append((str(net), hijacker, "internet"))
        elif kind == "no_roa":
            announcements.append((str(net), asn, "internet"))  # no ROA row

    # ---------------- Write the files ----------------
    write_csv(OUTPUT_DIR / "roas.csv",
              ["prefix", "max_length", "origin_as"], roas)
    write_csv(OUTPUT_DIR / "announcements.csv",
              ["prefix", "origin_as", "source"], announcements)

    # ---------------- Summary ----------------
    print(f"Wrote {len(roas)} ROAs to roas.csv")
    print(f"Wrote {len(announcements)} announcements to announcements.csv")
    print(f"  northlake: {sum(a[2] == 'northlake' for a in announcements)}")
    print(f"  customer:  {sum(a[2] == 'customer' for a in announcements)}")
    print(f"  internet:  {sum(a[2] == 'internet' for a in announcements)} "
          f"({', '.join(f'{k}={v}' for k, v in INTERNET_COUNTS.items())})")
    b = customer_22s[broken_customer]
    print(f"Fixed customer case: AS{CUSTOMER_AS_START + broken_customer} "
          f"announces {next(b.subnets(new_prefix=24))}, covered by an exact /24 ROA "
          f"(the {b} ROA stays at max_length 22)")


def write_csv(path, header, rows):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(rows)


if __name__ == "__main__":
    main()
