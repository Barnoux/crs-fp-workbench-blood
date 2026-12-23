"""Keep the bundled Caddy fixtures synthetic and free of private traffic data."""

import gzip
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest


CDIR = Path(__file__).parent / "fixtures" / "caddy"
FIXTURES = sorted(CDIR.glob("*.gz"))
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
SENSITIVE_KEYS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "x-csrf-token",
    "x-request-email", "auth-email", "device-identifier", "x-device-identifier",
    "sec-websocket-key", "sec-websocket-accept", "account_contact", "account_id",
    "user_id", "email", "cert_hash", "ari_cert_id", "ari_unique_id",
    "err_trace", "stacktrace", "lock_key",
}
PAIR_RE = re.compile(r'\[(\w+) "((?:[^"\\]|\\.)*)"\]')
CLIENT_RE = re.compile(r'^\[client "([^"]*)"\]')
EMAIL_RE = re.compile(
    r"(?i)\b[A-Z0-9._%+-]+@(?!example\.test\b)[A-Z0-9.-]+\.[A-Z]{2,}\b"
)


def _records(path):
    with gzip.open(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def _keys(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key.lower()
            yield from _keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from _keys(child)


def _is_documentation_ip(value):
    if not value:
        return True
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in DOCUMENTATION_NETWORKS)


def _assert_synthetic_uri(value):
    if not value:
        return
    assert value.startswith("/sanitized/")
    assert urlsplit(value).query in {"", "cmd=cat"}


@pytest.mark.parametrize("path", FIXTURES, ids=lambda path: path.name)
def test_fixture_identities_are_synthetic(path):
    assert path.is_file()
    for record in _records(path):
        assert not SENSITIVE_KEYS.intersection(_keys(record))
        assert not EMAIL_RE.search(json.dumps(record))

        logger = record.get("logger", "")
        if logger == "http.log.access" or logger.startswith("http.log.access."):
            assert set(record) <= {"level", "ts", "logger", "msg", "request", "duration", "status", "size"}
            request = record["request"]
            host = request.get("host") or ""
            assert not host or host.endswith(".example.test")
            assert _is_documentation_ip(request.get("remote_ip"))
            assert _is_documentation_ip(request.get("client_ip"))
            _assert_synthetic_uri(request.get("uri"))
            assert set(request.get("headers", {})) <= {"User-Agent", "Referer", "Content-Type"}
        elif logger == "http.handlers.waf":
            message = record.get("msg", "")
            client = CLIENT_RE.match(message)
            if client:
                assert _is_documentation_ip(client.group(1))
            for key, value in PAIR_RE.findall(message):
                if key == "unique_id":
                    assert re.fullmatch(r"tx\d{8}", value)
                elif key == "uri":
                    _assert_synthetic_uri(value)
                elif key == "data" or key.startswith("data_match_"):
                    assert value in {"", "REDACTED"}
            if message == "WAF rule violation detected":
                host = record.get("hostname") or ""
                assert not host or host.endswith(".example.test")
                assert _is_documentation_ip(record.get("client_ip"))
                _assert_synthetic_uri(record.get("uri"))
                assert re.fullmatch(r"tx\d{8}", record["unique_id"])
        else:
            assert logger == "sanitized.system"
            assert set(record) <= {"level", "ts", "logger", "msg"}
