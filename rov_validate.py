"""
rov_validate.py - Route Origin Validation (RFC 6811) for the Northlake prototype.

Reads roas.csv and announcements.csv (made by generate_data.py) and labels
every announcement as Valid, Invalid, or NotFound.

Definitions (RFC 6811):
  covers  - the ROA's prefix contains the route's prefix
  matches - the ROA covers the route, AND the route's length is not longer
            than the ROA's max_length, AND the origin AS is the same

  Valid    - at least one ROA matches
  Invalid  - at least one ROA covers the route, but none matches
  NotFound - no ROA covers the route

Exit code: 0 if every northlake and customer announcement is Valid,
           1 otherwise (we must not announce those routes as they are).
"""

import csv
import ipaddress
import sys
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent
OUR_SOURCES = {"northlake", "customer"}   # routes Northlake would announce
STATES = ["Valid", "Invalid", "NotFound"]


def load_roas(path):
    roas = []
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            roas.append({
                "prefix": ipaddress.ip_network(row["prefix"]),
                "max_length": int(row["max_length"]),
                "origin_as": int(row["origin_as"]),
            })
    return roas


def load_announcements(path):
    anns = []
    with open(path, newline="") as f:
        # start=2 because line 1 of the file is the header
        for line_no, row in enumerate(csv.DictReader(f), start=2):
            anns.append({
                "line": line_no,
                "prefix": ipaddress.ip_network(row["prefix"]),
                "origin_as": int(row["origin_as"]),
                "source": row["source"],
            })
    return anns


def covers(roa, prefix):
    """True if the ROA's prefix contains the route's prefix."""
    return (roa["prefix"].version == prefix.version
            and prefix.subnet_of(roa["prefix"]))


def why_not_matching(roa, prefix, origin_as):
    """Explain why a covering ROA does not match this route."""
    problems = []
    if origin_as != roa["origin_as"]:
        problems.append(f"origin AS{origin_as} is not the authorized AS{roa['origin_as']}")
    if prefix.prefixlen > roa["max_length"]:
        problems.append(f"length {prefix.prefixlen} exceeds max length {roa['max_length']}")
    return f"covered by {roa['prefix']} but " + " and ".join(problems)


def validate(ann, roas):
    """Return (state, reason). Reason is empty for Valid."""
    prefix, origin_as = ann["prefix"], ann["origin_as"]
    covering = [r for r in roas if covers(r, prefix)]

    if not covering:
        return "NotFound", "no ROA covers this prefix"

    for roa in covering:
        if prefix.prefixlen <= roa["max_length"] and origin_as == roa["origin_as"]:
            return "Valid", ""

    reasons = [why_not_matching(r, prefix, origin_as) for r in covering]
    return "Invalid", "; ".join(reasons)


def main():
    roas = load_roas(DATA_DIR / "roas.csv")
    anns = load_announcements(DATA_DIR / "announcements.csv")

    sources = ["northlake", "customer", "internet"]
    counts = {s: {st: 0 for st in STATES} for s in sources}
    invalid_rows = []
    our_problems = []

    for ann in anns:
        state, reason = validate(ann, roas)
        counts.setdefault(ann["source"], {st: 0 for st in STATES})[state] += 1
        if state == "Invalid":
            invalid_rows.append((ann, reason))
        if ann["source"] in OUR_SOURCES and state != "Valid":
            our_problems.append((ann, state, reason))

    # ---- Summary table ----
    print(f"Checked {len(anns)} announcements against {len(roas)} ROAs\n")
    print(f"{'source':<10}{'Valid':>8}{'Invalid':>9}{'NotFound':>10}{'Total':>8}")
    print("-" * 45)
    totals = {st: 0 for st in STATES}
    for s, c in counts.items():
        print(f"{s:<10}{c['Valid']:>8}{c['Invalid']:>9}{c['NotFound']:>10}{sum(c.values()):>8}")
        for st in STATES:
            totals[st] += c[st]
    print("-" * 45)
    print(f"{'total':<10}{totals['Valid']:>8}{totals['Invalid']:>9}"
          f"{totals['NotFound']:>10}{sum(totals.values()):>8}")

    # ---- Every Invalid route, with the reason ----
    print(f"\nInvalid routes ({len(invalid_rows)}):")
    for ann, reason in invalid_rows:
        print(f"  line {ann['line']:>3}  {str(ann['prefix']):<18} AS{ann['origin_as']:<6} "
              f"{ann['source']:<10} {reason}")

    # ---- Pass/fail for routes we announce ----
    print()
    if our_problems:
        print(f"FAIL: {len(our_problems)} northlake/customer announcement(s) are not Valid:")
        for ann, state, reason in our_problems:
            print(f"  line {ann['line']:>3}  {ann['prefix']} AS{ann['origin_as']} "
                  f"({ann['source']}): {state} - {reason}")
        sys.exit(1)

    print("PASS: every northlake and customer announcement is Valid.")
    sys.exit(0)


if __name__ == "__main__":
    main()
