"""
Tests for the RFC 6811 classifier in rov_validate.py.

Each test builds ROAs and one announcement by hand and checks the
state that validate() returns. Run from the project folder with:  pytest
"""

import ipaddress
import sys
from pathlib import Path

# Let the tests import rov_validate.py from the project folder above.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rov_validate import validate  # noqa: E402


def roa(prefix, max_length, origin_as):
    return {"prefix": ipaddress.ip_network(prefix),
            "max_length": max_length,
            "origin_as": origin_as}


def ann(prefix, origin_as):
    return {"line": 0, "prefix": ipaddress.ip_network(prefix),
            "origin_as": origin_as, "source": "test"}


ROA_22 = roa("203.0.112.0/22", 22, 64500)
ROA_DOC_24 = roa("198.51.100.0/24", 24, 64501)


def test_1_exact_match_is_valid():
    state, reason = validate(ann("203.0.112.0/22", 64500), [ROA_22])
    assert state == "Valid"
    assert reason == ""


def test_2_longer_than_max_length_is_invalid():
    state, reason = validate(ann("203.0.113.0/24", 64500), [ROA_22])
    assert state == "Invalid"
    assert "length 24 exceeds max length 22" in reason


def test_3_wrong_origin_as_is_invalid():
    state, reason = validate(ann("198.51.100.0/24", 64510), [ROA_DOC_24])
    assert state == "Invalid"
    assert "origin AS64510 is not the authorized AS64501" in reason


def test_4_no_covering_roa_is_notfound():
    state, _ = validate(ann("192.0.2.0/24", 64502), [ROA_22, ROA_DOC_24])
    assert state == "NotFound"


def test_5_second_roa_makes_it_valid():
    # The /22 ROA alone would make this Invalid; one matching ROA is enough.
    roas = [ROA_22, roa("203.0.113.0/24", 24, 64500)]
    state, _ = validate(ann("203.0.113.0/24", 64500), roas)
    assert state == "Valid"


def test_6_length_ok_but_wrong_as_is_invalid():
    roas = [roa("203.0.112.0/22", 24, 64500)]
    state, reason = validate(ann("203.0.113.0/24", 64999), roas)
    assert state == "Invalid"
    assert "origin AS64999 is not the authorized AS64500" in reason
    assert "exceeds max length" not in reason
