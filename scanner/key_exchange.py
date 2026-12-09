"""Module 4: Ephemeral Key-Exchange Experiment and Session Resumption Analysis."""

from __future__ import annotations

import socket
import ssl
from typing import Any, Dict, List

from scanner.handshake import build_custom_client_hello, inspect_raw_handshake


def run_key_exchange_experiment(
    hostname: str,
    ip: str,
    port: int = 443,
    trials: int = 4,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Establish multiple independent TLS connections and compare server key shares."""
    trials = max(2, min(trials, 6))
    trial_results: List[Dict[str, Any]] = []
    observed_shares: List[str] = []

    for i in range(trials):
        rec, meta = build_custom_client_hello(hostname)
        res = inspect_raw_handshake(
            hostname=hostname,
            ip=ip,
            port=port,
            timeout=timeout,
            custom_record=rec,
            offered_meta=meta,
        )
        sh = res.get("server_hello", {})
        ks_hex = sh.get("selected_key_share_hex")
        group = sh.get("selected_group")
        if ks_hex:
            observed_shares.append(ks_hex)

        trial_results.append(
            {
                "trial": i + 1,
                "success": res.get("success", False),
                "negotiated_version": sh.get("negotiated_version"),
                "selected_cipher": sh.get("selected_cipher_suite"),
                "selected_group": group,
                "key_share_length_bytes": sh.get("selected_key_share_len"),
                "key_share_preview": (
                    f"{ks_hex[:24]}...{ks_hex[-16:]}" if ks_hex and len(ks_hex) > 40 else ks_hex
                ),
                "key_share_full_hex": ks_hex,
            }
        )

    unique_shares = set(observed_shares)
    total_captured = len(observed_shares)
    repeated_count = total_captured - len(unique_shares)

    if total_captured == 0:
        freshness_assessment = "No plaintext key shares captured (server may require RSA key transport or rejected probe)."
        ephemeral_status = "Unknown"
    elif len(unique_shares) == total_captured and total_captured >= 2:
        freshness_assessment = (
            f"All {total_captured}/{total_captured} connections produced cryptographically distinct "
            "ephemeral public key shares, confirming per-handshake ephemeral key generation."
        )
        ephemeral_status = "Confirmed Ephemeral (Unique per connection)"
    else:
        freshness_assessment = (
            f"Detected {repeated_count} repeated server public key share(s) across {total_captured} "
            "connections — indicates short-term key-share caching or static DH/ECDH reuse."
        )
        ephemeral_status = "Repeated Key Share Detected"

    # Session Resumption & Session Ticket probe using ssl.SSLSession
    resumption_info = _probe_session_resumption(hostname, ip, port, timeout)

    return {
        "trials_requested": trials,
        "shares_captured": total_captured,
        "unique_shares_count": len(unique_shares),
        "repeated_shares_count": repeated_count,
        "ephemeral_status": ephemeral_status,
        "freshness_assessment": freshness_assessment,
        "trials": trial_results,
        "session_resumption": resumption_info,
    }


def _probe_session_resumption(
    hostname: str, ip: str, port: int = 443, timeout: float = 5.0
) -> Dict[str, Any]:
    """Perform two consecutive SSLContext handshakes passing ssl.SSLSession to test resumption."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET

    saved_session = None
    first_reused = False
    second_reused = False
    has_ticket = False
    ticket_lifetime = None
    error_msg = None

    # Connection 1: Obtain session / ticket
    s1 = socket.socket(family, socket.SOCK_STREAM)
    s1.settimeout(timeout)
    try:
        s1.connect((ip, port))
        with ctx.wrap_socket(s1, server_hostname=hostname) as ssock1:
            # Read/write trigger not needed for TLS 1.2 ticket, but in TLS 1.3
            # NewSessionTicket arrives post-handshake; peek/settimeout reads it if sent immediately.
            ssock1.settimeout(0.4)
            try:
                ssock1.recv(1)
            except Exception:
                pass
            saved_session = ssock1.session
            first_reused = bool(getattr(ssock1, "session_reused", False))
            if saved_session is not None:
                has_ticket = bool(getattr(saved_session, "has_ticket", False))
                ticket_lifetime = getattr(saved_session, "ticket_lifetime_hint", None)
    except Exception as exc:
        error_msg = str(exc)
    finally:
        try:
            s1.close()
        except Exception:
            pass

    # Connection 2: Attempt resumption with saved session
    if saved_session is not None:
        s2 = socket.socket(family, socket.SOCK_STREAM)
        s2.settimeout(timeout)
        try:
            s2.connect((ip, port))
            with ctx.wrap_socket(
                s2, server_hostname=hostname, session=saved_session
            ) as ssock2:
                second_reused = bool(getattr(ssock2, "session_reused", False))
                if not has_ticket and ssock2.session is not None:
                    has_ticket = bool(getattr(ssock2.session, "has_ticket", False))
                    ticket_lifetime = getattr(
                        ssock2.session, "ticket_lifetime_hint", None
                    )
        except Exception as exc:
            error_msg = str(exc)
        finally:
            try:
                s2.close()
            except Exception:
                pass

    return {
        "session_captured": saved_session is not None,
        "first_connection_reused": first_reused,
        "second_connection_reused": second_reused,
        "session_ticket_observed": has_ticket,
        "ticket_lifetime_hint_seconds": ticket_lifetime,
        "error": error_msg,
    }
