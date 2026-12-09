"""Module 5: TLS Fingerprinting, Behavioral Experiments, PQC & Endpoint Consistency."""

from __future__ import annotations

from typing import Any, Dict, List

from scanner.handshake import (
    build_custom_client_hello,
    inspect_raw_handshake,
)


def run_behavioral_experiments(
    hostname: str,
    ips: List[str],
    port: int = 443,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Run controlled handshake variations to observe server stack behavior."""
    primary_ip = ips[0]
    experiments: List[Dict[str, Any]] = []

    # Experiment A: Standard modern ClientHello (with GREASE + PQC X25519MLKEM768 + TLS 1.3/1.2)
    rec_a, meta_a = build_custom_client_hello(
        hostname, include_grease=True, include_pqc_group=True
    )
    res_a = inspect_raw_handshake(
        hostname, primary_ip, port, timeout, custom_record=rec_a, offered_meta=meta_a
    )
    sh_a = res_a.get("server_hello", {})
    experiments.append(
        {
            "experiment": "Baseline (TLS 1.3 + GREASE + X25519MLKEM768 + X25519)",
            "success": res_a.get("success", False),
            "negotiated_version": sh_a.get("negotiated_version"),
            "selected_cipher": sh_a.get("selected_cipher_suite"),
            "selected_group": sh_a.get("selected_group"),
            "hrr_triggered": sh_a.get("is_hello_retry_request", False),
            "server_extension_order": sh_a.get("extension_order", []),
        }
    )

    # Experiment B: Server-preference vs Client-preference Cipher Ordering Probe
    # Reverse the TLS 1.3 cipher order (offer CHACHA20_POLY1305 first, AES_128_GCM last)
    reversed_ciphers = [0x1303, 0x1302, 0x1301, 0xCCA8, 0xC030, 0xC02F]
    rec_b, meta_b = build_custom_client_hello(
        hostname,
        cipher_suites=reversed_ciphers,
        include_grease=False,
        include_pqc_group=False,
    )
    res_b = inspect_raw_handshake(
        hostname, primary_ip, port, timeout, custom_record=rec_b, offered_meta=meta_b
    )
    sh_b = res_b.get("server_hello", {})
    experiments.append(
        {
            "experiment": "Reversed Cipher Preference (ChaCha20-Poly1305 offered first)",
            "success": res_b.get("success", False),
            "negotiated_version": sh_b.get("negotiated_version"),
            "selected_cipher": sh_b.get("selected_cipher_suite"),
            "selected_group": sh_b.get("selected_group"),
            "hrr_triggered": sh_b.get("is_hello_retry_request", False),
            "server_extension_order": sh_b.get("extension_order", []),
        }
    )

    # Experiment C: TLS 1.2 Fallback Probe (offer only TLS 1.2 in supported_versions)
    rec_c, meta_c = build_custom_client_hello(
        hostname,
        cipher_suites=[0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8],
        supported_versions=[0x0303],
        include_grease=False,
        include_pqc_group=False,
    )
    res_c = inspect_raw_handshake(
        hostname, primary_ip, port, timeout, custom_record=rec_c, offered_meta=meta_c
    )
    sh_c = res_c.get("server_hello", {})
    experiments.append(
        {
            "experiment": "TLS 1.2 Fallback Probe (supported_versions = [0x0303])",
            "success": res_c.get("success", False),
            "negotiated_version": sh_c.get("negotiated_version"),
            "selected_cipher": sh_c.get("selected_cipher_suite"),
            "selected_group": sh_c.get("selected_group"),
            "hrr_triggered": sh_c.get("is_hello_retry_request", False),
            "server_extension_order": sh_c.get("extension_order", []),
        }
    )

    # Experiment D: P-256 (secp256r1) Group Selection Probe (omit X25519 from supported_groups)
    rec_d, meta_d = build_custom_client_hello(
        hostname,
        supported_groups=[0x0017, 0x0018],
        include_grease=False,
        include_pqc_group=False,
    )
    res_d = inspect_raw_handshake(
        hostname, primary_ip, port, timeout, custom_record=rec_d, offered_meta=meta_d
    )
    sh_d = res_d.get("server_hello", {})
    experiments.append(
        {
            "experiment": "Group Fallback Probe (only secp256r1 / secp384r1 offered)",
            "success": res_d.get("success", False),
            "negotiated_version": sh_d.get("negotiated_version"),
            "selected_cipher": sh_d.get("selected_cipher_suite"),
            "selected_group": sh_d.get("selected_group"),
            "hrr_triggered": sh_d.get("is_hello_retry_request", False),
            "server_extension_order": sh_d.get("extension_order", []),
        }
    )

    # Multi-IP Endpoint Comparison (up to 4 resolved IPs)
    endpoint_comparisons: List[Dict[str, Any]] = []
    for target_ip in ips[:4]:
        rec_ip, meta_ip = build_custom_client_hello(
            hostname, include_grease=True, include_pqc_group=True
        )
        res_ip = inspect_raw_handshake(
            hostname, target_ip, port, timeout, custom_record=rec_ip, offered_meta=meta_ip
        )
        sh_ip = res_ip.get("server_hello", {})
        endpoint_comparisons.append(
            {
                "ip": target_ip,
                "ip_family": "IPv6" if ":" in target_ip else "IPv4",
                "success": res_ip.get("success", False),
                "negotiated_version": sh_ip.get("negotiated_version"),
                "selected_cipher": sh_ip.get("selected_cipher_suite"),
                "selected_group": sh_ip.get("selected_group"),
                "extension_order": " -> ".join(sh_ip.get("extension_order", [])),
            }
        )

    # Behavioral Inference: Cipher preference, GREASE, PQC, Implementation Family
    cipher_a = sh_a.get("selected_cipher_id")
    cipher_b = sh_b.get("selected_cipher_id")
    if cipher_a and cipher_b:
        if cipher_a == cipher_b:
            cipher_pref = "Server-enforced cipher preference (ignored client ChaCha20 priority)"
        elif cipher_b == 0x1303:
            cipher_pref = "Client-preference respected (selected ChaCha20-Poly1305 when offered first)"
        else:
            cipher_pref = f"Adaptive selection ({sh_a.get('selected_cipher_suite')} vs {sh_b.get('selected_cipher_suite')})"
    else:
        cipher_pref = "Insufficient handshake data"

    grease_accepted = res_a.get("success", False)
    pqc_supported = bool(
        sh_a.get("is_hello_retry_request")
        and sh_a.get("selected_group")
        and "MLKEM" in sh_a.get("selected_group", "")
    )

    # Probable TLS implementation stack clues (explicitly heuristic, never certain)
    ext_ids = sh_a.get("extension_type_ids", [])
    session_echo = sh_a.get("session_id_echo_len", 0)
    stack_clues: List[str] = []

    if sh_a.get("negotiated_version", "").startswith("TLS 1.3"):
        if session_echo == 32:
            stack_clues.append(
                "Echoes 32-byte legacy_session_id per RFC 8446 Section 4.1.3 middlebox compatibility mode."
            )
        if ext_ids == [0x002B, 0x0033]:
            stack_clues.append(
                "Minimalist ServerHello extension layout [supported_versions, key_share] typical of BoringSSL, Cloudflare/Go crypto/tls, or Rustls."
            )
        elif ext_ids == [0x0033, 0x002B]:
            stack_clues.append(
                "ServerHello extension order [key_share, supported_versions] commonly observed in OpenSSL 1.1.1 / 3.x deployments."
            )
        elif ext_ids:
            stack_clues.append(
                f"Observed ServerHello extension sequence: {sh_a.get('extension_order')}"
            )

    if pqc_supported:
        stack_clues.append(
            "Server actively requested X25519MLKEM768 hybrid post-quantum key share via HelloRetryRequest."
        )
    elif res_a.get("success"):
        stack_clues.append(
            "Server selected classical X25519 without HelloRetryRequest for X25519MLKEM768 (either PQC hybrid disabled or X25519 preferred when key share is already present)."
        )

    return {
        "experiments": experiments,
        "endpoint_comparisons": endpoint_comparisons,
        "cipher_preference_behavior": cipher_pref,
        "grease_tolerant": grease_accepted,
        "pqc_hybrid_observed": pqc_supported,
        "implementation_clues": stack_clues,
    }
