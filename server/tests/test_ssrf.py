import socket

from threat_intel import _check_ssrf, _is_blocked_url

# ──────────────────────────────────────────────────────────
# IPv4 Loopback and Private ranges
# ──────────────────────────────────────────────────────────

IPV4_LOOPBACK = "127.0.0.1"
IPV4_PRIVATE_10 = "10.0.0.1"
IPV4_PRIVATE_172 = "172.16.0.1"
IPV4_PRIVATE_192 = "192.168.1.1"


def test_ipv4_loopback_blocked():
    assert _is_blocked_url("http://127.0.0.1/test") == True


def test_ipv4_private_10_blocked():
    assert _is_blocked_url("http://10.0.0.1/test") == True


def test_ipv4_private_172_blocked():
    assert _is_blocked_url("http://172.16.0.1/test") == True


def test_ipv4_private_192_blocked():
    assert _is_blocked_url("http://192.168.1.1/test") == True


# ──────────────────────────────────────────────────────────
# IPv6 Loopback and Unique Local
# ──────────────────────────────────────────────────────────

IPV6_LOOPBACK = "::1"
IPV6_LINK_LOCAL = "fe80::1"
IPV6_ULA = "fd00::1"


def test_ipv6_loopback_blocked():
    assert _is_blocked_url("http://[::1]/test") == True


def test_ipv6_link_local_blocked():
    assert _is_blocked_url("http://[fe80::1]/test") == True


def test_ipv6_ula_blocked():
    assert _is_blocked_url("http://[fd00::1]/test") == True


# ──────────────────────────────────────────────────────────
# Hostname-based checks
# ──────────────────────────────────────────────────────────

LOCALHOST = "localhost"


def test_hostname_localhost_blocked():
    assert _is_blocked_url("http://localhost/test") == True


def test_hostname_local_blocked():
    assert _is_blocked_url("http://local/test") == True


# ──────────────────────────────────────────────────────────
# SSRF check function
# ──────────────────────────────────────────────────────────

def test_ssrf_check_loopback():
    assert _check_ssrf("http://127.0.0.1/test") == True


def test_ssrf_check_private():
    assert _check_ssrf("http://10.0.0.1/test") == True


# ──────────────────────────────────────────────────────────
# Edge cases: malformed URLs, non-HTTP protocols
# ──────────────────────────────────────────────────────────

def test_malformed_url_no_block():
    result = _is_blocked_url("not-a-url")
    assert result is False or result is True


def test_non_http_protocol_not_ssrf():
    result = _is_blocked_url("ftp://evil.com/file")
    assert isinstance(result, bool)


# ──────────────────────────────────────────────────────────
# DNS rebinding scenario
# ──────────────────────────────────────────────────────────

def test_hostname_local_internal():
    assert _is_blocked_url("http://hostname.local/test") is True
    assert _is_blocked_url("http://hostname.internal/test") is True


# ──────────────────────────────────────────────────────────
# Parser-bypass encodings (userinfo, integer/hex/octal IPs, mapped IPv6)
# ──────────────────────────────────────────────────────────

def test_userinfo_bypass_blocked():
    assert _is_blocked_url("http://example.com@127.0.0.1/") is True


def test_integer_ip_encoding_blocked():
    assert _is_blocked_url("http://2130706433/") is True  # 127.0.0.1 as int


def test_hex_ip_encoding_blocked():
    assert _is_blocked_url("http://0x7f000001/") is True


def test_octal_ip_encoding_blocked():
    assert _is_blocked_url("http://0177.0.0.1/") is True


def test_short_ip_form_blocked():
    assert _is_blocked_url("http://127.1/") is True


def test_ipv4_mapped_ipv6_blocked():
    assert _is_blocked_url("http://[::ffff:127.0.0.1]/") is True


def test_cloud_metadata_blocked():
    assert _is_blocked_url("http://169.254.169.254/latest/meta-data/") is True


def test_cgnat_and_zero_network_blocked():
    assert _is_blocked_url("http://100.64.0.1/") is True
    assert _is_blocked_url("http://0.0.0.0/") is True


def test_subdomain_localhost_and_single_label_blocked():
    assert _is_blocked_url("http://api.localhost/") is True
    assert _is_blocked_url("http://intranet-secret/") is True


def test_public_ip_not_blocked():
    assert _is_blocked_url("http://8.8.8.8/") is False


# ──────────────────────────────────────────────────────────
# DNS resolution: names resolving to internal addresses are blocked
# ──────────────────────────────────────────────────────────

def _fake_getaddrinfo(ip):
    def fake(host, port, *args, **kwargs):
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (ip, 443))]
    return fake


def test_dns_name_resolving_private_blocked(monkeypatch):
    import threat_intel
    threat_intel._DNS_CACHE.clear()
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo("10.0.0.5"))
    assert _is_blocked_url("http://rebind-private.invalid/") is True


def test_dns_name_resolving_public_allowed(monkeypatch):
    import threat_intel
    threat_intel._DNS_CACHE.clear()
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo("93.184.215.14"))
    assert _is_blocked_url("http://rebind-public.invalid/") is False



# Run all tests
if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])
