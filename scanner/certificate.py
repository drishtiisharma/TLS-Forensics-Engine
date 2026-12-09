"""Module 3: X.509 Certificate Chain Extraction and Cryptographic Forensics."""

from __future__ import annotations

import datetime
import socket
import ssl
from typing import Any, Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding, rsa


def _format_name(name: x509.Name) -> str:
    parts = []
    for attr in name:
        parts.append(f"{attr.oid._name}={attr.value}")
    return ", ".join(parts) if parts else "Empty Subject"


def _analyze_public_key(pub_key: Any) -> Dict[str, Any]:
    if isinstance(pub_key, rsa.RSAPublicKey):
        bits = pub_key.key_size
        nums = pub_key.public_numbers()
        strength = "Strong (>= 2048-bit)" if bits >= 2048 else "Weak (< 2048-bit)"
        return {
            "algorithm": "RSA",
            "key_size_bits": bits,
            "curve_or_params": f"Modulus {bits} bits, Exponent e={nums.e}",
            "strength_assessment": strength,
            "is_weak": bits < 2048,
        }
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        curve_name = pub_key.curve.name
        bits = pub_key.curve.key_size
        strength = "Strong (Modern ECC)" if bits >= 256 else "Weak (< 256-bit ECC)"
        return {
            "algorithm": "ECDSA / Elliptic Curve",
            "key_size_bits": bits,
            "curve_or_params": f"Curve {curve_name} ({bits}-bit)",
            "strength_assessment": strength,
            "is_weak": bits < 256,
        }
    if isinstance(pub_key, ed25519.Ed25519PublicKey):
        return {
            "algorithm": "Ed25519",
            "key_size_bits": 256,
            "curve_or_params": "Curve25519 (Edwards)",
            "strength_assessment": "Strong (Modern EdDSA)",
            "is_weak": False,
        }
    if isinstance(pub_key, ed448.Ed448PublicKey):
        return {
            "algorithm": "Ed448",
            "key_size_bits": 448,
            "curve_or_params": "Curve448 (Edwards)",
            "strength_assessment": "Strong (Modern EdDSA)",
            "is_weak": False,
        }
    if isinstance(pub_key, dsa.DSAPublicKey):
        return {
            "algorithm": "DSA (Legacy)",
            "key_size_bits": pub_key.key_size,
            "curve_or_params": f"DSA {pub_key.key_size}-bit",
            "strength_assessment": "Weak / Deprecated",
            "is_weak": True,
        }
    return {
        "algorithm": type(pub_key).__name__,
        "key_size_bits": None,
        "curve_or_params": "Unknown",
        "strength_assessment": "Unknown",
        "is_weak": False,
    }


def _verify_signature_pair(
    cert: x509.Certificate, issuer_cert: x509.Certificate
) -> Dict[str, Any]:
    """Cryptographically verify that issuer_cert signed cert."""
    issuer_pub = issuer_cert.public_key()
    sig = cert.signature
    tbs = cert.tbs_certificate_bytes
    hash_alg = cert.signature_hash_algorithm

    try:
        if isinstance(issuer_pub, rsa.RSAPublicKey):
            # Check if RSA-PSS or PKCS1v15
            sig_oid = cert.signature_algorithm_oid._name
            if "pss" in sig_oid.lower():
                issuer_pub.verify(
                    sig,
                    tbs,
                    padding.PSS(
                        mgf=padding.MGF1(hash_alg),
                        salt_length=padding.PSS.AUTO,
                    ),
                    hash_alg,
                )
            else:
                issuer_pub.verify(sig, tbs, padding.PKCS1v15(), hash_alg)
        elif isinstance(issuer_pub, ec.EllipticCurvePublicKey):
            issuer_pub.verify(sig, tbs, ec.ECDSA(hash_alg))
        elif isinstance(issuer_pub, ed25519.Ed25519PublicKey):
            issuer_pub.verify(sig, tbs)
        elif isinstance(issuer_pub, ed448.Ed448PublicKey):
            issuer_pub.verify(sig, tbs)
        else:
            return {
                "verified": False,
                "detail": f"Unsupported issuer public key type: {type(issuer_pub).__name__}",
            }
        return {
            "verified": True,
            "detail": f"Cryptographic signature mathematically verified against '{_format_name(issuer_cert.subject)}'",
        }
    except Exception as exc:
        return {
            "verified": False,
            "detail": f"Signature verification failed: {exc}",
        }


def _hostname_matches_san(hostname: str, sans: List[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for pattern in sans:
        pat = pattern.lower().rstrip(".")
        if pat == host:
            return True
        if pat.startswith("*."):
            suffix = pat[2:]
            if host.endswith("." + suffix) and host.count(".") == suffix.count(".") + 1:
                return True
    return False


def _certificate_der(certificate: Any) -> bytes:
    """Convert a chain item returned by Python/SSL into DER bytes."""
    if isinstance(certificate, (bytes, bytearray, memoryview)):
        return bytes(certificate)

    public_bytes = getattr(certificate, "public_bytes", None)
    if callable(public_bytes):
        return public_bytes(serialization.Encoding.DER)

    raise TypeError(
        f"Unsupported certificate-chain item type: {type(certificate).__name__}"
    )


def analyze_certificates(
    hostname: str, ip: str, port: int = 443, timeout: float = 6.0
) -> Dict[str, Any]:
    """Extract the full server certificate chain and perform cryptographic forensics."""
    now = datetime.datetime.now(datetime.timezone.utc)
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET

    # Step 1: Perform strict OS trust store verification check
    strict_verified = False
    strict_error: Optional[str] = None
    ctx_strict = ssl.create_default_context()
    ctx_strict.check_hostname = True
    ctx_strict.verify_mode = ssl.CERT_REQUIRED

    s1 = socket.socket(family, socket.SOCK_STREAM)
    s1.settimeout(timeout)
    try:
        s1.connect((ip, port))
        with ctx_strict.wrap_socket(s1, server_hostname=hostname):
            strict_verified = True
    except Exception as exc:
        strict_error = str(exc)
    finally:
        try:
            s1.close()
        except Exception:
            pass

    # Step 2: Retrieve full unverified chain bytes so even expired/misconfigured chains can be forensically inspected
    ctx_fetch = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx_fetch.check_hostname = False
    ctx_fetch.verify_mode = ssl.CERT_NONE

    der_chain: List[bytes] = []
    s2 = socket.socket(family, socket.SOCK_STREAM)
    s2.settimeout(timeout)
    try:
        s2.connect((ip, port))
        with ctx_fetch.wrap_socket(s2, server_hostname=hostname) as ssock:
            # Python 3.10+ supports get_unverified_chain()
            if hasattr(ssock, "get_unverified_chain"):
                chain_objs = ssock.get_unverified_chain() or []
                der_chain = [_certificate_der(c) for c in chain_objs]
            if not der_chain:
                leaf_der = ssock.getpeercert(binary_form=True)
                if leaf_der:
                    der_chain = [leaf_der]
    finally:
        try:
            s2.close()
        except Exception:
            pass

    if not der_chain:
        raise ValueError("Server did not present any X.509 certificate during handshake.")

    certs = [x509.load_der_x509_certificate(b) for b in der_chain]
    chain_details: List[Dict[str, Any]] = []

    for idx, cert in enumerate(certs):
        pub_info = _analyze_public_key(cert.public_key())
        sig_hash_name = (
            cert.signature_hash_algorithm.name.upper()
            if cert.signature_hash_algorithm
            else "Intrinsic (EdDSA)"
        )
        sig_alg_oid = cert.signature_algorithm_oid._name

        try:
            san_ext = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            sans = san_ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            sans = []

        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        is_expired = now > not_after
        not_yet_valid = now < not_before
        days_remaining = (not_after - now).days
        total_validity_days = (not_after - not_before).days

        weak_sig = any(
            w in sig_hash_name.lower() or w in sig_alg_oid.lower()
            for w in ("sha1", "md5", "md2")
        )

        # Signature verification against next cert in chain (or self if root)
        if idx + 1 < len(certs):
            sig_check = _verify_signature_pair(cert, certs[idx + 1])
        elif cert.issuer == cert.subject:
            sig_check = _verify_signature_pair(cert, cert)
            sig_check["detail"] += " (Self-signed root)"
        else:
            sig_check = {
                "verified": None,
                "detail": "Issuer certificate not transmitted in server chain (relies on local trust store root)",
            }

        role = (
            "Leaf (End-Entity)"
            if idx == 0
            else ("Root CA" if cert.issuer == cert.subject else f"Intermediate CA #{idx}")
        )

        chain_details.append(
            {
                "position": idx,
                "role": role,
                "subject": _format_name(cert.subject),
                "issuer": _format_name(cert.issuer),
                "serial_number_hex": format(cert.serial_number, "x").upper(),
                "version": cert.version.name,
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
                "days_remaining": days_remaining,
                "total_validity_days": total_validity_days,
                "is_expired": is_expired,
                "not_yet_valid": not_yet_valid,
                "public_key": pub_info,
                "signature_algorithm": sig_alg_oid,
                "signature_hash": sig_hash_name,
                "weak_signature_algorithm": weak_sig,
                "sans": sans,
                "signature_verification": sig_check,
                "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex().upper(),
            }
        )

    leaf = chain_details[0]
    hostname_match = _hostname_matches_san(hostname, leaf["sans"])

    # Chain ordering check
    chain_issues: List[str] = []
    if not strict_verified:
        chain_issues.append(f"OS Trust Store Verification Failed: {strict_error}")
    if not hostname_match:
        chain_issues.append(
            f"Hostname '{hostname}' does not match leaf SANs: {leaf['sans']}"
        )
    if leaf["is_expired"]:
        chain_issues.append("Leaf certificate is EXPIRED.")
    if leaf["not_yet_valid"]:
        chain_issues.append("Leaf certificate is NOT YET VALID.")
    for i in range(len(certs) - 1):
        if certs[i].issuer != certs[i + 1].subject:
            chain_issues.append(
                f"Chain discontinuity between position {i} and {i + 1}: issuer does not match next subject."
            )

    return {
        "trust_store_verified": strict_verified,
        "trust_store_error": strict_error,
        "hostname_matches_san": hostname_match,
        "chain_length": len(chain_details),
        "chain_issues": chain_issues,
        "leaf": leaf,
        "chain": chain_details,
    }
