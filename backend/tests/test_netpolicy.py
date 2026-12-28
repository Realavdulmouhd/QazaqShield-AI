import pytest

from qazaqshield.urlintel.netpolicy import EgressDenied, check_addresses, is_public, resolve_checked


@pytest.mark.parametrize(
    "addr",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "224.0.0.1",
        "::127.0.0.1",
        "::169.254.169.254",
        "::ffff:0:127.0.0.1",
        "::ffff:8.8.8.8",
        "fec0::1",
        "fd00:ec2::254",
        "2001::1",
        "2002:7f00:1::1",
        "ff02::1",
        "192.88.99.1",
        "168.63.129.16",
    ],
)
def test_non_public_blocked(addr: str) -> None:
    assert not is_public(addr)


@pytest.mark.parametrize(
    "addr", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2a00:1450:4001::64"]
)
def test_public_allowed(addr: str) -> None:
    assert is_public(addr)


def test_any_private_address_rejects_host() -> None:
    # DNS answers mixing public and private addresses are a rebinding pattern.
    with pytest.raises(EgressDenied):
        check_addresses(["8.8.8.8", "10.0.0.1"])


def test_empty_resolution_rejected() -> None:
    with pytest.raises(EgressDenied):
        check_addresses([])


def test_port_policy() -> None:
    with pytest.raises(EgressDenied):
        resolve_checked("example.com", 22)


def test_localhost_name_rejected() -> None:
    with pytest.raises(EgressDenied):
        resolve_checked("localhost", 443)
