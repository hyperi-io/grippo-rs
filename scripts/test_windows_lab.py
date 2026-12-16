"""Tests for windows_lab's stand-ins for the addresses in an image."""

import windows_lab


def test_swaps_replaces_an_out_of_range_quad_as_a_public_address() -> None:
    mapping = windows_lab.swaps("host 10.0.256.1 and 10.0.1.2", 0)

    assert mapping["10.0.256.1"] == "192.0.2.100"
    assert "10.0.1.2" not in mapping
