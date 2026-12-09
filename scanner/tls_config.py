"""Module 1: Website Resolution and TLS Configuration Analysis."""

from __future__ import annotations

import socket
import ssl
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import dns.resolver


def normalize_target(raw_input: str) -> Tuple[str, int]:
    """Normalize a URL or domain string into (hostname, port)."""
    target = raw_input.strip()
    if not target:
        raise ValueError("Target domain or URL cannot be empty.")

    if "://" not in target:
        target = f"https://{target}"

    parsed = urlparse(target)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Could not extract a valid hostname from '{raw_input}'.")

    port = parsed.port or 443
    return hostname.lower(), port


def resolve_domain(hostname: str, timeout: float = 4.0) -> Dict[str, Any]:
    """Resolve A, AAAA, and CNAME records using dnspython with socket fallback."""
    result: Dict[str, Any] = {
        "hostname": hostname,
        "ipv4": [],
        "ipv6": [],
        "cname": [],
        "errors": [],
    }

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    for rtype, key in [("A", "ipv4"), ("AAAA", "ipv6"), ("CNAME", "cname")]:
        try:
            answers = resolver.resolve(hostname, rtype)
            for rdata in answers:
                val = rdata.to_text().rstrip(".")
                if val not in result[key]:
                    result[key].append(val)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            pass
        except Exception as exc:
            result["errors"].append(f"{rtype} lookup note: {exc}")

    # Fallback via OS getaddrinfo if dnspython returned no IPs
    if not result["ipv4"] and not result["ipv6"]:
        try:
            infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
            for family, _, _, _, sockaddr in infos:
                ip = sockaddr[0]
                if family == socket.AF_INET and ip not in result["ipv4"]:
                    result["ipv4"].append(ip)
                elif family == socket.AF_INET6 and ip not in result["ipv6"]:
                    result["ipv6"].append(ip)
        except Exception as exc:
            result["errors"].append(f"System DNS fallback failed: {exc}")

    return result


def _probe_single_tls_version(
    hostname: str,
    ip: str,
    port: int,
    tls_version: ssl.TLSVersion,
    label: str,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Attempt a handshake pinned to a specific TLS version."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_default_certs()

    try:
        ctx.minimum_version = tls_version
        ctx.maximum_version = tls_version
    except (ValueError, ssl.SSLError) as exc:
        return {
            "version": label,
            "supported": False,
            "status": "Client OpenSSL Unsupported",
            "cipher": None,
            "error": str(exc),
        }

    # Older TLS versions on modern OpenSSL may need SECLEVEL=1 to test support
    if label in ("TLS 1.0", "TLS 1.1"):
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
        except ssl.SSLError:
            pass

    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    raw_sock = socket.socket(family, socket.SOCK_STREAM)
    raw_sock.settimeout(timeout)

    try:
        raw_sock.connect((ip, port))
        with ctx.wrap_socket(raw_sock, server_hostname=hostname) as ssock:
            cipher = ssock.cipher()
            return {
                "version": label,
                "supported": True,
                "status": "Supported",
                "cipher": cipher[0] if cipher else None,
                "secret_bits": cipher[2] if cipher else None,
                "error": None,
            }
    except ssl.SSLError as exc:
        return {
            "version": label,
            "supported": False,
            "status": "Rejected / Unsupported",
            "cipher": None,
            "error": getattr(exc, "reason", str(exc)),
        }
    except Exception as exc:
        return {
            "version": label,
            "supported": False,
            "status": "Connection Error",
            "cipher": None,
            "error": str(exc),
        }
    finally:
        try:
            raw_sock.close()
        except Exception:
            pass


def analyze_tls_configuration(
    hostname: str, port: int = 443, timeout: float = 6.0
) -> Dict[str, Any]:
    """Perform Module 1 inspection: DNS resolution, default negotiation, and version matrix."""
    dns_info = resolve_domain(hostname, timeout=timeout)
    all_ips = dns_info["ipv4"] + dns_info["ipv6"]
    if not all_ips:
        raise ConnectionError(
            f"Unable to resolve any IPv4 or IPv6 addresses for '{hostname}'."
        )

    primary_ip = dns_info["ipv4"][0] if dns_info["ipv4"] else dns_info["ipv6"][0]

    # Default modern negotiation with ALPN offered
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except NotImplementedError:
        pass

    family = socket.AF_INET6 if ":" in primary_ip else socket.AF_INET
    raw_sock = socket.socket(family, socket.SOCK_STREAM)
    raw_sock.settimeout(timeout)

    negotiated: Dict[str, Any] = {}
    try:
        raw_sock.connect((primary_ip, port))
        with ctx.wrap_socket(raw_sock, server_hostname=hostname) as ssock:
            cipher_tuple = ssock.cipher() or ("Unknown", "Unknown", 0)
            shared_ciphers = ssock.shared_ciphers() or []
            compression = ssock.compression()
            alpn = ssock.selected_alpn_protocol()
            negotiated = {
                "connected_ip": primary_ip,
                "port": port,
                "negotiated_version": ssock.version() or "Unknown",
                "cipher_name": cipher_tuple[0],
                "cipher_protocol": cipher_tuple[1],
                "secret_bits": cipher_tuple[2],
                "alpn_protocol": alpn if alpn else "None negotiated",
                "compression": compression if compression else "Disabled (null)",
                "client_offered_ciphers_count": len(shared_ciphers),
                "openssl_version": ssl.OPENSSL_VERSION,
            }
    finally:
        try:
            raw_sock.close()
        except Exception:
            pass

    # Probe TLS version support matrix
    version_candidates = [
        (ssl.TLSVersion.TLSv1, "TLS 1.0"),
        (ssl.TLSVersion.TLSv1_1, "TLS 1.1"),
        (ssl.TLSVersion.TLSv1_2, "TLS 1.2"),
        (ssl.TLSVersion.TLSv1_3, "TLS 1.3"),
    ]
    version_matrix: List[Dict[str, Any]] = []
    for tls_ver, label in version_candidates:
        version_matrix.append(
            _probe_single_tls_version(
                hostname=hostname,
                ip=primary_ip,
                port=port,
                tls_version=tls_ver,
                label=label,
                timeout=min(timeout, 4.5),
            )
        )

    return {
        "dns": dns_info,
        "primary_ip": primary_ip,
        "negotiated": negotiated,
        "version_matrix": version_matrix,
    }
