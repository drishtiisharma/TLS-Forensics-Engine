"""Cryptographic Algorithm Decomposition, Explanations, and RFC 8446 HKDF Verification."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Dict


def decompose_cipher_suite(cipher_name: str, negotiated_version: str) -> Dict[str, Any]:
    """Parse a TLS cipher suite string into cryptographic primitives and educational explanations."""
    upper = (cipher_name or "").upper()
    is_tls13 = "1.3" in (negotiated_version or "") or upper.startswith("TLS_AES_") or upper.startswith("TLS_CHACHA20_")

    # Key Exchange & Auth
    if is_tls13:
        kex = "ECDHE / Ephemeral Key Share (negotiated separately via key_share extension)"
        auth = "Certificate Signature (RSA-PSS / ECDSA / EdDSA in encrypted CertificateVerify)"
    else:
        if "ECDHE" in upper:
            kex = "ECDHE (Elliptic Curve Diffie-Hellman Ephemeral)"
        elif "DHE" in upper:
            kex = "DHE (Finite-Field Diffie-Hellman Ephemeral)"
        elif "TLS_RSA" in upper:
            kex = "Static RSA Key Transport (No Forward Secrecy)"
        else:
            kex = "Unknown / Custom"

        if "ECDSA" in upper:
            auth = "ECDSA"
        elif "RSA" in upper:
            auth = "RSA"
        else:
            auth = "Certificate-based"

    # Symmetric Cipher, Mode, Key Length
    if "CHACHA20_POLY1305" in upper:
        sym_alg = "ChaCha20"
        mode = "Poly1305 AEAD (Stream Cipher + Carter-Wegman MAC)"
        key_len = 256
        aead = True
    elif "AES_256_GCM" in upper:
        sym_alg = "AES"
        mode = "GCM (Galois/Counter Mode — AEAD)"
        key_len = 256
        aead = True
    elif "AES_128_GCM" in upper:
        sym_alg = "AES"
        mode = "GCM (Galois/Counter Mode — AEAD)"
        key_len = 128
        aead = True
    elif "AES_128_CCM_8" in upper:
        sym_alg = "AES"
        mode = "CCM_8 (Counter with CBC-MAC, 64-bit tag — AEAD)"
        key_len = 128
        aead = True
    elif "AES_128_CCM" in upper:
        sym_alg = "AES"
        mode = "CCM (Counter with CBC-MAC — AEAD)"
        key_len = 128
        aead = True
    elif "AES_256_CBC" in upper:
        sym_alg = "AES"
        mode = "CBC (Cipher Block Chaining — Legacy Non-AEAD)"
        key_len = 256
        aead = False
    elif "AES_128_CBC" in upper:
        sym_alg = "AES"
        mode = "CBC (Cipher Block Chaining — Legacy Non-AEAD)"
        key_len = 128
        aead = False
    else:
        sym_alg = "Unknown"
        mode = "Unknown"
        key_len = 0
        aead = False

    # Hash / HKDF / PRF
    if upper.endswith("SHA384"):
        hash_alg = "SHA-384"
        hkdf_role = "HKDF-Extract / HKDF-Expand-Label using HMAC-SHA384" if is_tls13 else "TLS 1.2 PRF with HMAC-SHA384"
    elif upper.endswith("SHA256"):
        hash_alg = "SHA-256"
        hkdf_role = "HKDF-Extract / HKDF-Expand-Label using HMAC-SHA256" if is_tls13 else "TLS 1.2 PRF with HMAC-SHA256"
    elif upper.endswith("SHA"):
        hash_alg = "SHA-1 (Legacy HMAC)"
        hkdf_role = "TLS 1.2 PRF with HMAC-SHA256; record MAC uses legacy HMAC-SHA1"
    else:
        hash_alg = "Unknown"
        hkdf_role = "Unknown"

    return {
        "cipher_suite": cipher_name,
        "protocol_era": "TLS 1.3 (AEAD-only)" if is_tls13 else "TLS 1.2 or earlier",
        "key_exchange": kex,
        "authentication": auth,
        "symmetric_cipher": sym_alg,
        "encryption_mode": mode,
        "key_length_bits": key_len,
        "is_aead": aead,
        "hash_algorithm": hash_alg,
        "kdf_description": hkdf_role,
        "how_components_work_together": (
            f"1. Key Exchange ({kex}) establishes a shared ephemeral secret between client and server without transmitting the secret over the wire. "
            f"2. Authentication ({auth}) cryptographically binds that ephemeral key share to the server's X.509 certificate private key so an active attacker cannot impersonate the domain. "
            f"3. Key Derivation ({hkdf_role}) stretches the shared secret and handshake transcript hash into distinct directional traffic keys and IVs. "
            f"4. Bulk Record Protection ({sym_alg} in {mode} with {key_len}-bit key) encrypts application data and attaches an integrity authentication tag to every TLS record."
        ),
    }


def hkdf_extract(salt: bytes, ikm: bytes, hash_mod=hashlib.sha256) -> bytes:
    """RFC 5869 HKDF-Extract(salt, IKM) -> PRK."""
    if not salt:
        salt = b"\x00" * hash_mod().digest_size
    return hmac.new(salt, ikm, hash_mod).digest()


def hkdf_expand_label(
    secret: bytes,
    label: str,
    context: bytes,
    length: int,
    hash_mod=hashlib.sha256,
) -> bytes:
    """RFC 8446 Section 7.1 HKDF-Expand-Label."""
    full_label = b"tls13 " + label.encode("ascii")
    hkdf_label = (
        length.to_bytes(2, "big")
        + len(full_label).to_bytes(1, "big")
        + full_label
        + len(context).to_bytes(1, "big")
        + context
    )
    hash_len = hash_mod().digest_size
    n = (length + hash_len - 1) // hash_len
    okm = b""
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(secret, t + hkdf_label + bytes([i]), hash_mod).digest()
        okm += t
    return okm[:length]


def verify_rfc8448_hkdf_test_vector() -> Dict[str, Any]:
    """Validate HKDF-Extract and HKDF-Expand-Label against RFC 8448 Section 3 (1-RTT TLS 1.3 trace)."""
    # RFC 8448 Section 3 known test vector values:
    # Early Secret with zero PSK and zero salt (SHA-256):
    # 33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a
    zero_32 = b"\x00" * 32
    early_secret = hkdf_extract(zero_32, zero_32, hashlib.sha256)
    empty_hash = hashlib.sha256(b"").digest()
    derived_secret = hkdf_expand_label(
        early_secret, "derived", empty_hash, 32, hashlib.sha256
    )

    expected_early = "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
    expected_derived = "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"

    passed = (
        early_secret.hex() == expected_early
        and derived_secret.hex() == expected_derived
    )

    return {
        "vector_source": "RFC 8448 Section 3 (TLS 1.3 1-RTT Handshake Trace)",
        "early_secret_computed": early_secret.hex(),
        "early_secret_expected": expected_early,
        "derived_secret_computed": derived_secret.hex(),
        "derived_secret_expected": expected_derived,
        "self_test_passed": passed,
        "key_schedule_overview": [
            {
                "stage": "1. Early Secret",
                "formula": "HKDF-Extract(salt=0, IKM=PSK or 0^HashLen)",
                "purpose": "Seeds the TLS 1.3 key schedule; binds optional Pre-Shared Key (PSK) or zero-filled salt for fresh handshakes.",
            },
            {
                "stage": "2. Handshake Secret",
                "formula": "HKDF-Extract(salt=Derive-Secret(Early, 'derived', ''), IKM=ECDHE_Shared_Secret)",
                "purpose": "Injects ephemeral Diffie-Hellman entropy (e.g. X25519 or P-256) to guarantee Forward Secrecy.",
            },
            {
                "stage": "3. Handshake Traffic Keys",
                "formula": "HKDF-Expand-Label(Handshake_Secret, 'c hs traffic' / 's hs traffic', Transcript_Hash(CH..SH), HashLen)",
                "purpose": "Encrypts EncryptedExtensions, Certificate, CertificateVerify, and Finished messages in TLS 1.3.",
            },
            {
                "stage": "4. Master Secret & Application Traffic Keys",
                "formula": "HKDF-Extract(Derive-Secret(HS, 'derived', ''), 0) -> Expand('c ap traffic' / 's ap traffic')",
                "purpose": "Derives symmetric traffic keys (key) and static IVs (iv) for HTTP/2 or HTTP/1.1 application records.",
            },
            {
                "stage": "5. Per-Record AEAD Nonce Construction",
                "formula": "Nonce = write_iv XOR pad_left_64bit(64-bit_record_sequence_number)",
                "purpose": "Guarantees a unique 96-bit nonce per encrypted TLS record without transmitting explicit nonces on the wire.",
            },
        ],
    }
