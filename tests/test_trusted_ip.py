"""Tests para get_trusted_client_ip — X-Forwarded-For resolution."""

from auth_service.security.trusted_ip import get_trusted_client_ip


class TestDirectIP:
    """Sin proxy — IP directa."""

    def test_returns_direct_ip_no_headers(self):
        result = get_trusted_client_ip("192.0.2.21", None, None, [])
        assert result == "192.0.2.21"

    def test_returns_direct_ip_ignores_headers_when_no_trusted(self):
        result = get_trusted_client_ip(
            "192.0.2.21", "192.0.2.2", "192.0.2.3", []
        )
        assert result == "192.0.2.21"


class TestTrustedProxy:
    """Con proxy trusted — usa X-Forwarded-For."""

    def test_uses_forwarded_for(self):
        result = get_trusted_client_ip(
            "127.0.0.1", "203.0.113.50", None, ["127.0.0.1"]
        )
        assert result == "203.0.113.50"

    def test_uses_first_ip_in_list(self):
        result = get_trusted_client_ip(
            "192.0.2.9", "203.0.113.50, 70.41.3.18", None, ["172.0.0.0/8"]
        )
        assert result == "203.0.113.50"

    def test_uses_real_ip_when_no_forwarded(self):
        result = get_trusted_client_ip(
            "192.0.2.2", None, "203.0.113.99", ["192.0.2.1/8"]
        )
        assert result == "203.0.113.99"

    def test_trusted_cidr_range(self):
        result = get_trusted_client_ip(
            "192.0.2.10", "1.2.3.4", None, ["172.0.0.0/8"]
        )
        assert result == "1.2.3.4"


class TestUntrustedProxy:
    """Proxy no trusted — ignora headers."""

    def test_untrusted_ip_returns_direct(self):
        result = get_trusted_client_ip(
            "8.8.8.8", "1.2.3.4", None, ["127.0.0.1"]
        )
        assert result == "8.8.8.8"


class TestMalformedIP:
    """IPs inválidas."""

    def test_malformed_ip_returns_as_is(self):
        result = get_trusted_client_ip("not-an-ip", "1.2.3.4", None, ["127.0.0.1"])
        assert result == "not-an-ip"

    def test_empty_ip(self):
        result = get_trusted_client_ip("", None, None, [])
        assert result == ""
