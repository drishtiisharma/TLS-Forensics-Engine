"""Cryptographic Intelligence Engine: Cross-Module Correlation and Evidence Grading."""

from __future__ import annotations

from typing import Any, Dict, List


def run_cryptographic_intelligence(
    config_data: Dict[str, Any],
    handshake_data: Dict[str, Any],
    cert_data: Dict[str, Any],
    kex_data: Dict[str, Any],
    behavior_data: Dict[str, Any],
    cipher_decomp: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Synthesize findings across Modules 1-5 with evidence provenance and confidence levels."""
    findings: List[Dict[str, Any]] = []

    negotiated = config_data.get("negotiated", {})
    neg_ver = negotiated.get("negotiated_version", "Unknown")
    cipher_name = negotiated.get("cipher_name", "Unknown")
    leaf = cert_data.get("leaf", {})
    leaf_pub = leaf.get("public_key", {})
    sh = handshake_data.get("server_hello", {})

    # 1. Forward Secrecy & Ephemeral Key-Share Correlation
    ephemeral_status = kex_data.get("ephemeral_status", "Unknown")
    selected_group = sh.get("selected_group") or cipher_decomp.get("key_exchange", "Unknown")
    if "ECDHE" in cipher_decomp.get("key_exchange", "") or "1.3" in neg_ver:
        if ephemeral_status == "Confirmed Ephemeral (Unique per connection)":
            findings.append(
                {
                    "title": "Forward Secrecy Confirmed Both Structurally and Empirically",
                    "category": "Key Exchange & Forward Secrecy",
                    "evidence_type": "Directly Observed + Mathematically Derived",
                    "confidence": "High",
                    "evidence": (
                        f"Negotiated {neg_ver} with group {selected_group}; "
                        f"{kex_data.get('unique_shares_count')}/{kex_data.get('shares_captured')} independent trials produced unique public key shares."
                    ),
                    "explanation": (
                        "Because ephemeral Diffie-Hellman secrets are generated fresh per handshake and discarded after deriving traffic keys, "
                        "future compromise of the server's long-term X.509 private key cannot decrypt past captured sessions."
                    ),
                }
            )
        elif ephemeral_status == "Repeated Key Share Detected":
            findings.append(
                {
                    "title": "Server Reused Ephemeral Public Key Share Across Connections",
                    "category": "Key Exchange & Forward Secrecy",
                    "evidence_type": "Directly Observed",
                    "confidence": "High",
                    "evidence": kex_data.get("freshness_assessment", ""),
                    "explanation": (
                        "While the protocol negotiates ECDHE, repeating identical server public key shares across consecutive connections indicates "
                        "semi-static key caching (e.g., rotating keys on a timer rather than per connection), narrowing the forward-secrecy window."
                    ),
                }
            )
        else:
            findings.append(
                {
                    "title": "Protocol Provides Forward Secrecy (Key-Share Freshness Unverified)",
                    "category": "Key Exchange & Forward Secrecy",
                    "evidence_type": "Mathematically Derived",
                    "confidence": "Medium",
                    "evidence": f"Negotiated {neg_ver} / {cipher_name}, though raw key shares could not be compared across multiple probes.",
                    "explanation": "TLS 1.3 and ECDHE cipher suites mandate ephemeral Diffie-Hellman key agreement by specification.",
                }
            )
    else:
        findings.append(
            {
                "title": "Lack of Forward Secrecy (Static RSA Key Transport)",
                "category": "Key Exchange & Forward Secrecy",
                "evidence_type": "Directly Observed",
                "confidence": "High",
                "evidence": f"Negotiated {neg_ver} with non-ephemeral cipher suite {cipher_name}.",
                "explanation": (
                    "Static RSA key exchange encrypts the premaster secret directly under the leaf certificate's public key. "
                    "If the certificate private key is ever compromised, all recorded traffic can be decrypted retroactively."
                ),
            }
        )

    # 2. Certificate Public-Key Algorithm vs Negotiated TLS Authentication Mechanism
    cert_alg = leaf_pub.get("algorithm", "Unknown")
    cert_params = leaf_pub.get("curve_or_params", "Unknown")
    if "1.3" in neg_ver:
        findings.append(
            {
                "title": f"Certificate Key ({cert_alg}) Decoupled from Cipher Suite String in TLS 1.3",
                "category": "Authentication & Certificate Binding",
                "evidence_type": "Directly Observed + Mathematically Derived",
                "confidence": "High",
                "evidence": (
                    f"Leaf certificate uses {cert_alg} ({cert_params}), signed with {leaf.get('signature_algorithm')}; "
                    f"negotiated cipher suite is {cipher_name}."
                ),
                "explanation": (
                    "Unlike TLS 1.2 (where cipher names explicitly embedded _RSA_ or _ECDSA_), TLS 1.3 decouples authentication from the cipher suite. "
                    f"The server proves possession of its {cert_alg} private key inside the encrypted CertificateVerify handshake message."
                ),
            }
        )
    else:
        auth_in_cipher = cipher_decomp.get("authentication", "Unknown")
        consistent = (
            ("RSA" in cert_alg and "RSA" in auth_in_cipher)
            or ("ECDSA" in cert_alg and "ECDSA" in auth_in_cipher)
        )
        findings.append(
            {
                "title": "Certificate Key Type Matches TLS 1.2 Cipher Authentication"
                if consistent
                else "Certificate Key Type vs TLS 1.2 Cipher Authentication Mismatch",
                "category": "Authentication & Certificate Binding",
                "evidence_type": "Directly Observed",
                "confidence": "High",
                "evidence": f"Leaf certificate public key is {cert_alg} ({cert_params}); negotiated cipher authentication is {auth_in_cipher}.",
                "explanation": (
                    "In TLS 1.2, the ServerKeyExchange signature algorithm must match the public key type embedded in the leaf X.509 certificate."
                ),
            }
        )

    # 3. AEAD Composition & Cipher Suite Security
    if cipher_decomp.get("is_aead"):
        findings.append(
            {
                "title": f"Modern AEAD Record Protection ({cipher_decomp.get('symmetric_cipher')} / {cipher_decomp.get('encryption_mode')})",
                "category": "Symmetric Encryption & Integrity",
                "evidence_type": "Directly Observed + Mathematically Derived",
                "confidence": "High",
                "evidence": (
                    f"Cipher {cipher_name} uses {cipher_decomp.get('key_length_bits')}-bit "
                    f"{cipher_decomp.get('symmetric_cipher')} with {cipher_decomp.get('hash_algorithm')} KDF."
                ),
                "explanation": (
                    "Authenticated Encryption with Associated Data (AEAD) binds confidentiality and integrity into a single cryptographic primitive, "
                    "eliminating padding-oracle and MAC-then-encrypt vulnerabilities present in legacy CBC suites."
                ),
            }
        )
    else:
        findings.append(
            {
                "title": "Legacy Non-AEAD Block Cipher Mode Negotiated (CBC)",
                "category": "Symmetric Encryption & Integrity",
                "evidence_type": "Directly Observed",
                "confidence": "High",
                "evidence": f"Negotiated cipher suite {cipher_name} uses {cipher_decomp.get('encryption_mode')}.",
                "explanation": (
                    "CBC-mode TLS cipher suites use separate MAC-then-encrypt constructions that are historically susceptible to timing/padding side-channels "
                    "and are completely removed in TLS 1.3."
                ),
            }
        )

    # 4. Legacy Protocol Support & Weak Cryptography Audit
    supported_legacy = [
        v["version"]
        for v in config_data.get("version_matrix", [])
        if v.get("supported") and v.get("version") in ("TLS 1.0", "TLS 1.1")
    ]
    weak_certs = [
        c for c in cert_data.get("chain", []) if c.get("weak_signature_algorithm") or c.get("public_key", {}).get("is_weak")
    ]
    if supported_legacy or weak_certs or cert_data.get("chain_issues"):
        issues_summary = []
        if supported_legacy:
            issues_summary.append(f"Deprecated protocols enabled: {', '.join(supported_legacy)}")
        if weak_certs:
            issues_summary.append(f"{len(weak_certs)} certificate(s) in chain use weak hash or short key")
        if cert_data.get("chain_issues"):
            issues_summary.extend(cert_data["chain_issues"])
        findings.append(
            {
                "title": "Deprecated Protocol or Certificate Configuration Findings Detected",
                "category": "Weak & Outdated Cryptography",
                "evidence_type": "Directly Observed",
                "confidence": "High",
                "evidence": "; ".join(issues_summary),
                "explanation": (
                    "RFC 8996 deprecates TLS 1.0 and TLS 1.1 due to weak cipher suites and SHA-1 transcript dependencies. "
                    "Certificate chain or hostname anomalies can allow man-in-the-middle impersonation if clients bypass validation."
                ),
            }
        )
    else:
        findings.append(
            {
                "title": "No Deprecated TLS Protocols (1.0/1.1) or Weak Certificate Primitives Observed",
                "category": "Weak & Outdated Cryptography",
                "evidence_type": "Directly Observed",
                "confidence": "High",
                "evidence": (
                    f"TLS 1.0/1.1 rejected; leaf certificate verified ({cert_data.get('trust_store_verified')}), "
                    f"SAN matched ({cert_data.get('hostname_matches_san')}), signature hash {leaf.get('signature_hash')}."
                ),
                "explanation": "The endpoint enforces modern protocol versions and collision-resistant SHA-2/EdDSA certificate signatures.",
            }
        )

    # 5. Multi-IP Endpoint Consistency
    endpoints = behavior_data.get("endpoint_comparisons", [])
    successful_eps = [e for e in endpoints if e.get("success")]
    if len(successful_eps) >= 2:
        configs = {
            (e.get("negotiated_version"), e.get("selected_cipher"), e.get("selected_group"))
            for e in successful_eps
        }
        consistent = len(configs) == 1
        findings.append(
            {
                "title": "Consistent Cryptographic Configuration Across Resolved IP Endpoints"
                if consistent
                else "Configuration Drift Detected Across Resolved IP Endpoints",
                "category": "Infrastructure & Endpoint Consistency",
                "evidence_type": "Directly Observed",
                "confidence": "High",
                "evidence": f"Probed {len(successful_eps)} resolved IP endpoints ({', '.join(e['ip'] for e in successful_eps)}); unique parameter tuples: {len(configs)}.",
                "explanation": (
                    "Anycast or multi-A/AAAA DNS deployments occasionally route traffic to heterogeneous edge terminators with differing TLS policies."
                ),
            }
        )
    else:
        findings.append(
            {
                "title": "Single IP Endpoint Evaluated",
                "category": "Infrastructure & Endpoint Consistency",
                "evidence_type": "Directly Observed",
                "confidence": "Unknown",
                "evidence": f"Only {len(successful_eps)} responsive IP endpoint was available for cross-IP comparison.",
                "explanation": "Multiple responsive A or AAAA records are required to assess multi-endpoint cryptographic parity.",
            }
        )

    # 6. Implementation & Post-Quantum Readiness Inference
    clues = behavior_data.get("implementation_clues", [])
    pqc = behavior_data.get("pqc_hybrid_observed", False)
    findings.append(
        {
            "title": "Post-Quantum Hybrid Key Exchange (X25519MLKEM768) Active"
            if pqc
            else "Behavioral TLS Stack & Post-Quantum Readiness Profile",
            "category": "Implementation Fingerprinting & PQC",
            "evidence_type": "Inferred from Wire Behavior",
            "confidence": "Medium" if clues else "Low",
            "evidence": (
                f"Cipher preference: {behavior_data.get('cipher_preference_behavior')}; "
                f"GREASE tolerant: {behavior_data.get('grease_tolerant')}; "
                + (" ".join(clues) if clues else "Limited ServerHello extension markers.")
            ),
            "explanation": (
                "ServerHello extension ordering, HelloRetryRequest behavior, and cipher selection order provide probable fingerprints of the underlying TLS library "
                "(such as OpenSSL, BoringSSL, Rustls, or Go crypto/tls), though middleboxes or CDNs can mask origin stacks."
            ),
        }
    )

    return findings
