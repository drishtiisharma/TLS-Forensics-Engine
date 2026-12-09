"""Module 2: Raw TLS Record & ClientHello / ServerHello Wire Inspection."""

from __future__ import annotations

import os
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

TLS_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2 (or TLS 1.3 legacy_version)",
    0x0304: "TLS 1.3",
}

CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
}

NAMED_GROUPS = {
    0x0017: "secp256r1 (P-256)",
    0x0018: "secp384r1 (P-384)",
    0x0019: "secp521r1 (P-521)",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x11EC: "X25519MLKEM768 (Post-Quantum Hybrid)",
    0x6399: "X25519Kyber768Draft00 (Post-Quantum Hybrid)",
}

SIGNATURE_ALGORITHMS = {
    0x0401: "rsa_pkcs1_sha256",
    0x0501: "rsa_pkcs1_sha384",
    0x0601: "rsa_pkcs1_sha512",
    0x0403: "ecdsa_secp256r1_sha256",
    0x0503: "ecdsa_secp384r1_sha384",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519",
    0x0808: "ed448",
}

EXTENSION_NAMES = {
    0x0000: "server_name (SNI)",
    0x0005: "status_request (OCSP Stapling)",
    0x000A: "supported_groups",
    0x000B: "ec_point_formats",
    0x000D: "signature_algorithms",
    0x0010: "application_layer_protocol_negotiation (ALPN)",
    0x0012: "signed_certificate_timestamp",
    0x0017: "extended_master_secret",
    0x001B: "compress_certificate",
    0x0023: "session_ticket",
    0x002B: "supported_versions",
    0x002D: "psk_key_exchange_modes",
    0x0033: "key_share",
    0xFF01: "renegotiation_info",
}

GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}

HANDSHAKE_TYPES = {
    1: "ClientHello",
    2: "ServerHello",
    4: "NewSessionTicket",
    8: "EncryptedExtensions",
    11: "Certificate",
    12: "ServerKeyExchange",
    13: "CertificateRequest",
    14: "ServerHelloDone",
    15: "CertificateVerify",
    16: "ClientKeyExchange",
    20: "Finished",
}

CONTENT_TYPES = {
    20: "ChangeCipherSpec (20)",
    21: "Alert (21)",
    22: "Handshake (22)",
    23: "ApplicationData / TLS 1.3 Encrypted Wrapper (23)",
}

TLS13_HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)


def is_grease(val: int) -> bool:
    return val in GREASE_VALUES


def format_code(val: int, lookup: Dict[int, str]) -> str:
    if is_grease(val):
        return f"GREASE (0x{val:04x})"
    name = lookup.get(val, "Unknown")
    return f"{name} (0x{val:04x})"


def build_custom_client_hello(
    hostname: str,
    cipher_suites: Optional[List[int]] = None,
    supported_groups: Optional[List[int]] = None,
    supported_versions: Optional[List[int]] = None,
    include_grease: bool = True,
    include_pqc_group: bool = True,
    extension_order: Optional[List[str]] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    """Construct a standards-compliant TLS 1.3/1.2 ClientHello wire packet."""
    client_random = os.urandom(32)
    session_id = os.urandom(32)

    if cipher_suites is None:
        cipher_suites = [
            0x1301,  # TLS_AES_128_GCM_SHA256
            0x1302,  # TLS_AES_256_GCM_SHA384
            0x1303,  # TLS_CHACHA20_POLY1305_SHA256
            0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xC02C,  # TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            0xC030,  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            0xCCA9,  # TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0xCCA8,  # TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            0xC013,  # TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
            0x009C,  # TLS_RSA_WITH_AES_128_GCM_SHA256
        ]
    if include_grease:
        cipher_suites = [0x0A0A] + list(cipher_suites)

    if supported_groups is None:
        supported_groups = [0x001D, 0x0017, 0x0018, 0x0019]
        if include_pqc_group:
            supported_groups = [0x11EC] + supported_groups
    if include_grease:
        supported_groups = [0x2A2A] + list(supported_groups)

    if supported_versions is None:
        supported_versions = [0x0304, 0x0303]
    if include_grease:
        supported_versions = [0x3A3A] + list(supported_versions)

    sig_algs = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807
    ]

    # Build individual extensions
    ext_map: Dict[str, bytes] = {}

    # 1. SNI (0x0000)
    host_bytes = hostname.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_map["sni"] = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    # 2. supported_groups (0x000a)
    groups_bytes = b"".join(struct.pack("!H", g) for g in supported_groups)
    groups_payload = struct.pack("!H", len(groups_bytes)) + groups_bytes
    ext_map["supported_groups"] = (
        struct.pack("!HH", 0x000A, len(groups_payload)) + groups_payload
    )

    # 3. ec_point_formats (0x000b)
    ext_map["ec_point_formats"] = struct.pack("!HHBB", 0x000B, 2, 1, 0)

    # 4. signature_algorithms (0x000d)
    sig_bytes = b"".join(struct.pack("!H", s) for s in sig_algs)
    sig_payload = struct.pack("!H", len(sig_bytes)) + sig_bytes
    ext_map["signature_algorithms"] = (
        struct.pack("!HH", 0x000D, len(sig_payload)) + sig_payload
    )

    # 5. ALPN (0x0010)
    alpn_protos = [b"h2", b"http/1.1"]
    alpn_encoded = b"".join(struct.pack("!B", len(p)) + p for p in alpn_protos)
    alpn_payload = struct.pack("!H", len(alpn_encoded)) + alpn_encoded
    ext_map["alpn"] = struct.pack("!HH", 0x0010, len(alpn_payload)) + alpn_payload

    # 6. status_request (0x0005)
    ext_map["status_request"] = struct.pack("!HHBHH", 0x0005, 5, 1, 0, 0)

    # 7. extended_master_secret (0x0017)
    ext_map["ems"] = struct.pack("!HH", 0x0017, 0)

    # 8. session_ticket (0x0023)
    ext_map["session_ticket"] = struct.pack("!HH", 0x0023, 0)

    # 9. supported_versions (0x002b)
    ver_bytes = b"".join(struct.pack("!H", v) for v in supported_versions)
    ver_payload = struct.pack("!B", len(ver_bytes)) + ver_bytes
    ext_map["supported_versions"] = (
        struct.pack("!HH", 0x002B, len(ver_payload)) + ver_payload
    )

    # 10. psk_key_exchange_modes (0x002d) -> psk_dhe_ke (1)
    ext_map["psk_modes"] = struct.pack("!HHBB", 0x002D, 2, 1, 1)

    # 11. key_share (0x0033) -> Offer X25519 public key (32 bytes) + optional GREASE key share
    x25519_pub = os.urandom(32)
    ks_entries = b""
    if include_grease:
        ks_entries += struct.pack("!HHB", 0x2A2A, 1, 0x00)
    ks_entries += struct.pack("!HH", 0x001D, len(x25519_pub)) + x25519_pub
    ks_payload = struct.pack("!H", len(ks_entries)) + ks_entries
    ext_map["key_share"] = struct.pack("!HH", 0x0033, len(ks_payload)) + ks_payload

    if include_grease:
        ext_map["grease_ext"] = struct.pack("!HHB", 0x4A4A, 1, 0x00)

    default_order = [
        "grease_ext",
        "sni",
        "ems",
        "session_ticket",
        "supported_groups",
        "ec_point_formats",
        "signature_algorithms",
        "alpn",
        "status_request",
        "supported_versions",
        "psk_modes",
        "key_share",
    ]
    order = extension_order or [k for k in default_order if k in ext_map]
    extensions_blob = b"".join(ext_map[k] for k in order if k in ext_map)

    ciphers_blob = b"".join(struct.pack("!H", c) for c in cipher_suites)

    body = (
        struct.pack("!H", 0x0303)  # legacy_version = TLS 1.2
        + client_random
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!H", len(ciphers_blob))
        + ciphers_blob
        + struct.pack("!BB", 1, 0)  # compression_methods: null (0x00)
        + struct.pack("!H", len(extensions_blob))
        + extensions_blob
    )

    handshake_msg = (
        struct.pack("!B", 1)  # HandshakeType.client_hello (1)
        + len(body).to_bytes(3, "big")
        + body
    )

    # Record header: ContentType.handshake (22), legacy_record_version 0x0301
    record = struct.pack("!BHH", 22, 0x0301, len(handshake_msg)) + handshake_msg

    offered_summary = {
        "client_random_hex": client_random.hex(),
        "session_id_hex": session_id.hex(),
        "sni": hostname,
        "cipher_suites": [format_code(c, CIPHER_SUITES) for c in cipher_suites],
        "cipher_suite_ids": cipher_suites,
        "supported_groups": [format_code(g, NAMED_GROUPS) for g in supported_groups],
        "supported_group_ids": supported_groups,
        "signature_algorithms": [
            format_code(s, SIGNATURE_ALGORITHMS) for s in sig_algs
        ],
        "supported_versions": [
            format_code(v, TLS_VERSIONS) for v in supported_versions
        ],
        "alpn_offered": ["h2", "http/1.1"],
        "key_share_offered": ["x25519 (0x001d)"],
        "grease_included": include_grease,
        "record_length": len(record),
    }
    return record, offered_summary


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _parse_extensions(ext_bytes: bytes, is_server: bool = True) -> List[Dict[str, Any]]:
    idx = 0
    parsed: List[Dict[str, Any]] = []
    while idx + 4 <= len(ext_bytes):
        ext_type, ext_len = struct.unpack("!HH", ext_bytes[idx : idx + 4])
        idx += 4
        data = ext_bytes[idx : idx + ext_len]
        idx += ext_len

        detail: Dict[str, Any] = {
            "type_id": ext_type,
            "type_hex": f"0x{ext_type:04x}",
            "name": format_code(ext_type, EXTENSION_NAMES),
            "length": ext_len,
            "raw_hex": data.hex(),
            "parsed": {},
        }

        if ext_type == 0x002B:  # supported_versions
            if is_server and len(data) == 2:
                ver = struct.unpack("!H", data)[0]
                detail["parsed"]["selected_version"] = format_code(ver, TLS_VERSIONS)
                detail["parsed"]["selected_version_id"] = ver
            elif not is_server and len(data) >= 1:
                vlen = data[0]
                vers = [
                    struct.unpack("!H", data[1 + i : 3 + i])[0]
                    for i in range(0, vlen, 2)
                ]
                detail["parsed"]["versions"] = [
                    format_code(v, TLS_VERSIONS) for v in vers
                ]

        elif ext_type == 0x0033:  # key_share
            if is_server and len(data) >= 4:
                group, klen = struct.unpack("!HH", data[:4])
                kdata = data[4 : 4 + klen]
                detail["parsed"]["selected_group"] = format_code(group, NAMED_GROUPS)
                detail["parsed"]["selected_group_id"] = group
                detail["parsed"]["key_exchange_len"] = klen
                detail["parsed"]["key_exchange_hex"] = kdata.hex()
            elif is_server and len(data) == 2:
                # HelloRetryRequest selected_group only
                group = struct.unpack("!H", data)[0]
                detail["parsed"]["hrr_requested_group"] = format_code(
                    group, NAMED_GROUPS
                )
                detail["parsed"]["selected_group_id"] = group

        elif ext_type == 0x0010 and len(data) >= 3:  # ALPN
            list_len = struct.unpack("!H", data[:2])[0]
            pos = 2
            protos = []
            while pos < 2 + list_len and pos < len(data):
                plen = data[pos]
                pos += 1
                protos.append(data[pos : pos + plen].decode("utf-8", errors="replace"))
                pos += plen
            detail["parsed"]["protocols"] = protos

        elif ext_type == 0x000A and len(data) >= 2:  # supported_groups
            glen = struct.unpack("!H", data[:2])[0]
            groups = [
                struct.unpack("!H", data[2 + i : 4 + i])[0]
                for i in range(0, glen, 2)
                if 4 + i <= len(data)
            ]
            detail["parsed"]["groups"] = [format_code(g, NAMED_GROUPS) for g in groups]

        parsed.append(detail)
    return parsed


def _parse_server_hello_body(body: bytes) -> Dict[str, Any]:
    if len(body) < 38:
        return {"error": "Truncated ServerHello message"}

    legacy_ver = struct.unpack("!H", body[:2])[0]
    server_random = body[2:34]
    is_hrr = server_random == TLS13_HRR_RANDOM
    sid_len = body[34]
    idx = 35
    session_id = body[idx : idx + sid_len]
    idx += sid_len

    if idx + 3 > len(body):
        return {"error": "Truncated ServerHello after session_id"}

    cipher_id, comp_method = struct.unpack("!HB", body[idx : idx + 3])
    idx += 3

    extensions = []
    if idx + 2 <= len(body):
        ext_total_len = struct.unpack("!H", body[idx : idx + 2])[0]
        idx += 2
        extensions = _parse_extensions(body[idx : idx + ext_total_len], is_server=True)

    negotiated_version = format_code(legacy_ver, TLS_VERSIONS)
    selected_group = None
    selected_key_share_hex = None
    selected_key_share_len = None
    selected_alpn = None

    for ext in extensions:
        if ext["type_id"] == 0x002B and "selected_version" in ext["parsed"]:
            negotiated_version = ext["parsed"]["selected_version"]
        elif ext["type_id"] == 0x0033:
            selected_group = ext["parsed"].get("selected_group") or ext["parsed"].get(
                "hrr_requested_group"
            )
            selected_key_share_hex = ext["parsed"].get("key_exchange_hex")
            selected_key_share_len = ext["parsed"].get("key_exchange_len")
        elif ext["type_id"] == 0x0010 and ext["parsed"].get("protocols"):
            selected_alpn = ext["parsed"]["protocols"][0]

    return {
        "is_hello_retry_request": is_hrr,
        "legacy_version": format_code(legacy_ver, TLS_VERSIONS),
        "negotiated_version": negotiated_version,
        "server_random_hex": server_random.hex(),
        "session_id_echo_len": sid_len,
        "session_id_echo_hex": session_id.hex(),
        "selected_cipher_suite": format_code(cipher_id, CIPHER_SUITES),
        "selected_cipher_id": cipher_id,
        "compression_method": comp_method,
        "extensions": extensions,
        "extension_order": [e["name"] for e in extensions],
        "extension_type_ids": [e["type_id"] for e in extensions],
        "selected_group": selected_group,
        "selected_key_share_hex": selected_key_share_hex,
        "selected_key_share_len": selected_key_share_len,
        "selected_alpn": selected_alpn,
    }


def _parse_server_key_exchange_tls12(body: bytes) -> Dict[str, Any]:
    """Parse ECDHE parameters from TLS 1.2 ServerKeyExchange if plaintext."""
    if len(body) < 4:
        return {}
    curve_type = body[0]
    if curve_type == 3:  # named_curve
        named_curve, pub_len = struct.unpack("!HB", body[1:4])
        pub_bytes = body[4 : 4 + pub_len]
        return {
            "curve_type": "named_curve (3)",
            "selected_group": format_code(named_curve, NAMED_GROUPS),
            "selected_group_id": named_curve,
            "public_key_len": pub_len,
            "public_key_hex": pub_bytes.hex(),
        }
    return {"curve_type": f"other ({curve_type})"}


def inspect_raw_handshake(
    hostname: str,
    ip: str,
    port: int = 443,
    timeout: float = 5.0,
    custom_record: Optional[bytes] = None,
    offered_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Send a raw ClientHello over TCP and parse all publicly observable server TLS records."""
    if custom_record is None or offered_meta is None:
        custom_record, offered_meta = build_custom_client_hello(hostname)

    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    records_observed: List[Dict[str, Any]] = []
    handshake_messages: List[Dict[str, Any]] = []
    server_hello: Dict[str, Any] = {}
    tls12_ske: Dict[str, Any] = {}
    alert_info: Optional[Dict[str, Any]] = None

    try:
        sock.connect((ip, port))
        sock.sendall(custom_record)

        # Read up to 6 TLS records before server blocks waiting for ClientFinished
        sock.settimeout(min(timeout, 2.0))
        for rec_idx in range(6):
            hdr = _recv_exact(sock, 5)
            if len(hdr) < 5:
                break
            ctype, rver, rlen = struct.unpack("!BHH", hdr)
            if rlen > 16384 + 2048:
                break
            payload = _recv_exact(sock, rlen)
            if len(payload) < rlen:
                break

            rec_entry = {
                "record_index": rec_idx + 1,
                "content_type_id": ctype,
                "content_type": CONTENT_TYPES.get(ctype, f"Unknown ({ctype})"),
                "record_version": format_code(rver, TLS_VERSIONS),
                "payload_length": rlen,
                "encrypted": ctype == 23,
            }
            records_observed.append(rec_entry)

            if ctype == 21 and len(payload) >= 2:  # Alert
                alert_info = {
                    "level": "Fatal (2)" if payload[0] == 2 else f"Warning ({payload[0]})",
                    "description_code": payload[1],
                }
                break

            if ctype == 22:  # Plaintext Handshake record
                pos = 0
                while pos + 4 <= len(payload):
                    htype = payload[pos]
                    hlen = int.from_bytes(payload[pos + 1 : pos + 4], "big")
                    hbody = payload[pos + 4 : pos + 4 + hlen]
                    pos += 4 + hlen
                    hname = HANDSHAKE_TYPES.get(htype, f"HandshakeType({htype})")
                    handshake_messages.append(
                        {
                            "type_id": htype,
                            "name": hname,
                            "length": hlen,
                            "visibility": "Plaintext (Publicly Observable)",
                        }
                    )
                    if htype == 2:  # ServerHello
                        server_hello = _parse_server_hello_body(hbody)
                    elif htype == 12:  # ServerKeyExchange (TLS 1.2)
                        tls12_ske = _parse_server_key_exchange_tls12(hbody)
                    elif htype == 14:  # ServerHelloDone (TLS 1.2)
                        break

                if any(m["type_id"] == 14 for m in handshake_messages):
                    break

            elif ctype == 23:
                # In TLS 1.3, post-ServerHello handshake messages (EncryptedExtensions,
                # Certificate, CertificateVerify, Finished) are wrapped in ApplicationData (23)
                handshake_messages.append(
                    {
                        "type_id": 23,
                        "name": "Encrypted Handshake Flight (EncryptedExtensions / Certificate / CertificateVerify / Finished)",
                        "length": rlen,
                        "visibility": "Encrypted (Requires TLS 1.3 Handshake Traffic Secret)",
                    }
                )
    except socket.timeout:
        pass
    except Exception as exc:
        if not server_hello:
            return {
                "success": False,
                "error": str(exc),
                "client_hello": offered_meta,
                "server_hello": {},
                "records_observed": records_observed,
                "handshake_messages": handshake_messages,
            }
    finally:
        try:
            sock.close()
        except Exception:
            pass

    # Merge TLS 1.2 ServerKeyExchange curve info if ServerHello didn't have TLS 1.3 key_share
    if not server_hello.get("selected_group") and tls12_ske.get("selected_group"):
        server_hello["selected_group"] = tls12_ske["selected_group"]
        server_hello["selected_key_share_hex"] = tls12_ske.get("public_key_hex")
        server_hello["selected_key_share_len"] = tls12_ske.get("public_key_len")

    return {
        "success": bool(server_hello),
        "alert": alert_info,
        "client_hello": offered_meta,
        "server_hello": server_hello,
        "tls12_server_key_exchange": tls12_ske,
        "records_observed": records_observed,
        "handshake_messages": handshake_messages,
    }
