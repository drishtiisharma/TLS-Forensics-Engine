"""TLS Cryptographic Forensics Engine — Streamlit dashboard."""

from __future__ import annotations

import datetime
from typing import Any, Dict

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from analysis.correlation import run_cryptographic_intelligence
from analysis.crypto_analysis import (
    decompose_cipher_suite,
    verify_rfc8448_hkdf_test_vector,
)
from analysis.vulnerability_assessment import assess_cryptographic_vulnerabilities
from reports.report_generator import (
    generate_html_report,
    generate_json_report,
    generate_pdf_report,
)
from scanner.certificate import analyze_certificates
from scanner.fingerprint import run_behavioral_experiments
from scanner.handshake import inspect_raw_handshake
from scanner.key_exchange import run_key_exchange_experiment
from scanner.tls_config import analyze_tls_configuration, normalize_target

st.set_page_config(
    page_title="TLS Cryptographic Forensics Engine",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.title("TLS Cryptographic Forensics Engine")
st.markdown(
    "Explore how a website establishes secure HTTPS connections. "
    "The scan checks TLS settings, handshake behavior, and certificates, then explains "
    "what it observed in a set of readable results."
)

st.subheader("Start a scan")
target_input = st.text_input(
    "Website domain or HTTPS URL",
    placeholder="example.com or https://example.com:8443",
    help=(
        "Enter a domain or HTTPS URL. The scan uses the hostname and optional port; "
        "it does not inspect the page or use any URL path."
    ),
)

kex_trials = st.selectbox(
    "Key-share trials",
    options=[3, 4, 5],
    index=1,
    help=(
        "How many separate TLS connections to compare when checking whether "
        "the server returns fresh public key shares. More trials take longer."
    ),
)
start_clicked = st.button("Start Analysis", type="primary", use_container_width=True)


def execute_full_forensic_scan(raw_target: str, trials: int) -> Dict[str, Any]:
    hostname, port = normalize_target(raw_target)
    progress = st.progress(0, text="Initializing forensic probes...")

    # Module 1
    progress.progress(12, text="Module 1/5: Resolving DNS endpoints and probing TLS versions...")
    mod1 = analyze_tls_configuration(hostname, port=port)
    primary_ip = mod1["primary_ip"]
    all_ips = mod1["dns"]["ipv4"] + mod1["dns"]["ipv6"]

    # Module 2
    progress.progress(32, text="Module 2/5: Capturing and dissecting raw ClientHello / ServerHello wire records...")
    mod2 = inspect_raw_handshake(hostname=hostname, ip=primary_ip, port=port)

    # Module 3
    progress.progress(52, text="Module 3/5: Extracting X.509 certificate chain and verifying signatures...")
    mod3 = analyze_certificates(hostname=hostname, ip=primary_ip, port=port)

    # Module 4
    progress.progress(72, text=f"Module 4/5: Running {trials}-connection ephemeral key-share & resumption experiment...")
    mod4 = run_key_exchange_experiment(
        hostname=hostname, ip=primary_ip, port=port, trials=trials
    )

    # Module 5
    progress.progress(88, text="Module 5/5: Running behavioral cipher-order, fallback, GREASE & multi-IP probes...")
    mod5 = run_behavioral_experiments(hostname=hostname, ips=all_ips, port=port)

    # Cryptographic Decomposition & Intelligence Correlation
    progress.progress(96, text="Correlating cross-module evidence and validating HKDF test vectors...")
    neg = mod1["negotiated"]
    cipher_decomp = decompose_cipher_suite(
        neg.get("cipher_name", ""), neg.get("negotiated_version", "")
    )
    hkdf_info = verify_rfc8448_hkdf_test_vector()
    findings = run_cryptographic_intelligence(
        config_data=mod1,
        handshake_data=mod2,
        cert_data=mod3,
        kex_data=mod4,
        behavior_data=mod5,
        cipher_decomp=cipher_decomp,
    )
    vulnerability_assessment = assess_cryptographic_vulnerabilities(
        config_data=mod1,
        handshake_data=mod2,
        cert_data=mod3,
        kex_data=mod4,
        behavior_data=mod5,
        cipher_decomp=cipher_decomp,
        target_hostname=hostname,
    )

    progress.progress(100, text="Forensic analysis complete.")
    progress.empty()

    return {
        "meta": {
            "hostname": hostname,
            "port": port,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "kex_trials": trials,
        },
        "module1_config": mod1,
        "module2_handshake": mod2,
        "module3_certificate": mod3,
        "module4_key_exchange": mod4,
        "module5_behavior": mod5,
        "cipher_decomposition": cipher_decomp,
        "hkdf_reference": hkdf_info,
        "intelligence_findings": findings,
        "cryptographic_assessment": vulnerability_assessment,
    }


if start_clicked:
    if not target_input.strip():
        st.warning("Please enter a valid domain name or HTTPS URL.")
    else:
        try:
            st.session_state["forensic_bundle"] = execute_full_forensic_scan(
                target_input, kex_trials
            )
        except Exception as exc:
            st.error(f"Forensic scan halted: {exc}")

bundle: Dict[str, Any] | None = st.session_state.get("forensic_bundle")

if not bundle:
    st.info(
        "Enter a public website above, choose how many key-share trials to run, "
        "then select **Start Analysis**."
    )
    with st.container():
        st.markdown("**What the fields mean**")
        st.markdown(
            "- **Website domain or HTTPS URL:** For example, `example.com` or "
            "`https://example.com:8443`. A custom port is optional; the default is 443. "
            "Only the hostname and port are checked, not the web page.\n"
            "- **Key-share trials:** The scan opens 3, 4, or 5 separate connections "
            "to compare public key shares. Four is a reasonable starting point; "
            "more trials take longer and are still only a small sample."
        )
    st.caption(
        "Only scan systems you own or are authorized to assess. This tool makes a "
        "limited number of DNS lookups and TLS connections; it does not exploit the "
        "site or access private keys."
    )
    with st.expander("How to read the results"):
        st.markdown(
            """
            - **Observed** means the value was directly returned by the server, DNS, or a certificate.
            - **Derived** means it was calculated from observations or a published protocol formula.
            - **Inferred** means it is a possible explanation based on response patterns, not a certainty.
            - A failed probe can be caused by your network or local TLS software as well as by the server.

            Start with **Overview** for a summary. The other tabs provide the details and evidence behind it.
            """
        )
    with st.expander("What makes this different from a standard SSL checker?"):
        st.markdown(
            """
            - **Raw Wire Handshake Dissection:** Crafts real TLS `ClientHello` packets and parses binary `ServerHello` extensions (`supported_versions`, `key_share`, `ALPN`, `GREASE`) directly from the TCP socket.
            - **Controlled Ephemeral Key-Share Experiments:** Opens multiple independent TLS connections to verify whether the server generates fresh Diffie-Hellman public shares per connection or caches them.
            - **Cryptographic Intelligence Engine:** Correlates certificate keys, cipher AEAD modes, multi-IP endpoint parity, and TLS stack fingerprints with explicit **Observed / Derived / Inferred** provenance and confidence levels.
            """
        )
    st.stop()

# Unpack bundle
meta = bundle["meta"]
mod1 = bundle["module1_config"]
neg = mod1["negotiated"]
mod2 = bundle["module2_handshake"]
mod3 = bundle["module3_certificate"]
leaf = mod3["leaf"]
mod4 = bundle["module4_key_exchange"]
mod5 = bundle["module5_behavior"]
decomp = bundle["cipher_decomposition"]
hkdf_ref = bundle["hkdf_reference"]
findings = bundle["intelligence_findings"]
vulnerability_assessment = bundle.get("cryptographic_assessment", {})

# Export bar at top of results
exp_c1, exp_c2, exp_c3, exp_c4 = st.columns([3.5, 1, 1, 1])
with exp_c1:
    st.caption(
        f"Active Forensic Target: **{meta['hostname']}:{meta['port']}** (`{mod1['primary_ip']}`) — Captured {meta['timestamp_utc']}"
    )
with exp_c2:
    st.download_button(
        "Export JSON",
        data=generate_json_report(bundle),
        file_name=f"tls_forensics_{meta['hostname']}.json",
        mime="application/json",
        use_container_width=True,
    )
with exp_c3:
    st.download_button(
        "Export HTML",
        data=generate_html_report(bundle),
        file_name=f"tls_forensics_{meta['hostname']}.html",
        mime="text/html",
        use_container_width=True,
    )
with exp_c4:
    st.download_button(
        "Export PDF",
        data=generate_pdf_report(bundle),
        file_name=f"tls_forensics_{meta['hostname']}.pdf",
        mime="application/pdf",
        use_container_width=True,
    )

tabs = st.tabs(
    [
        "1. Overview",
        "2. TLS Configuration",
        "3. Handshake Analysis",
        "4. Certificate Forensics",
        "5. Key Exchange",
        "6. Behavioural Analysis",
        "7. Cryptographic Intelligence",
        "8. Visual Analytics",
        "9. Raw Evidence",
        "10. Vulnerability Assessment",
    ]
)

# ---------------------------------------------------------------------------
# 1. OVERVIEW
# ---------------------------------------------------------------------------
with tabs[0]:
    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.markdown(
            f'<div class="metric-card"><div class="metric-label">Negotiated Protocol</div>'
            f'<div class="metric-value">{neg.get("negotiated_version")}</div></div>',
            unsafe_allow_html=True,
        )
    with m2:
        st.markdown(
            f'<div class="metric-card"><div class="metric-label">Negotiated Cipher Suite</div>'
            f'<div class="metric-value">{neg.get("cipher_name")}</div></div>',
            unsafe_allow_html=True,
        )
    with m3:
        st.markdown(
            f'<div class="metric-card"><div class="metric-label">Key Exchange Group</div>'
            f'<div class="metric-value">{mod2.get("server_hello", {}).get("selected_group") or decomp.get("key_exchange")}</div></div>',
            unsafe_allow_html=True,
        )
    with m4:
        st.markdown(
            f'<div class="metric-card"><div class="metric-label">Leaf Certificate Key</div>'
            f'<div class="metric-value">{leaf.get("public_key", {}).get("curve_or_params")}</div></div>',
            unsafe_allow_html=True,
        )

    st.markdown("### Executive Forensic Summary")
    col_ov1, col_ov2 = st.columns(2)
    with col_ov1:
        st.markdown("**Resolved Network Endpoints**")
        st.write(f"- **Primary Connected IP:** `{mod1['primary_ip']}`")
        st.write(f"- **IPv4 (A) Records:** `{', '.join(mod1['dns']['ipv4']) or 'None'}`")
        st.write(f"- **IPv6 (AAAA) Records:** `{', '.join(mod1['dns']['ipv6']) or 'None'}`")
        st.write(f"- **CNAME Chain:** `{', '.join(mod1['dns']['cname']) or 'Direct A/AAAA'}`")
        st.write(f"- **ALPN Protocol:** `{neg.get('alpn_protocol')}`")
        st.write(f"- **TLS Compression:** `{neg.get('compression')}`")

    with col_ov2:
        st.markdown("**Posture Highlights**")
        st.write(f"- **Ephemeral Key-Share Status:** `{mod4.get('ephemeral_status')}`")
        st.write(f"- **Certificate Trust Verified:** `{mod3.get('trust_store_verified')}`")
        st.write(f"- **Hostname Matches SAN:** `{mod3.get('hostname_matches_san')}`")
        st.write(f"- **Leaf Days Remaining:** `{leaf.get('days_remaining')} days`")
        st.write(f"- **Cipher Selection Policy:** `{mod5.get('cipher_preference_behavior')}`")
        st.write(f"- **PQC Hybrid (X25519MLKEM768):** `{mod5.get('pqc_hybrid_observed')}`")

# ---------------------------------------------------------------------------
# 2. TLS CONFIGURATION
# ---------------------------------------------------------------------------
with tabs[1]:
    st.subheader("Cryptographic Suite Decomposition")
    c_left, c_right = st.columns([1.2, 1])
    with c_left:
        cfg_rows = [
            ("Negotiated TLS Version", neg.get("negotiated_version")),
            ("Cipher Suite", decomp.get("cipher_suite")),
            ("Protocol Era", decomp.get("protocol_era")),
            ("Key-Exchange Mechanism", decomp.get("key_exchange")),
            ("Authentication Algorithm", decomp.get("authentication")),
            ("Symmetric Encryption Algorithm", decomp.get("symmetric_cipher")),
            ("Encryption Mode", decomp.get("encryption_mode")),
            ("Symmetric Key Length", f"{decomp.get('key_length_bits')} bits"),
            ("Hash / HKDF Primitive", decomp.get("hash_algorithm")),
            ("ALPN Application Protocol", neg.get("alpn_protocol")),
            ("TLS Record Compression", neg.get("compression")),
        ]
        st.dataframe(
            pd.DataFrame(cfg_rows, columns=["Cryptographic Component", "Observed / Derived Value"]),
            use_container_width=True,
            hide_index=True,
        )

    with c_right:
        st.markdown("**How These Cryptographic Components Work Together**")
        st.info(decomp.get("how_components_work_together", ""))
        with st.expander("Glossary: Why TLS Compression is Disabled & What ALPN Does"):
            st.markdown(
                """
                - **TLS Compression (`null`):** Protocol-level compression (DEFLATE) was deprecated and forbidden in TLS 1.3 due to chosen-plaintext side-channel attacks (CRIME/BREACH) that leak secret cookies via compressed ciphertext length variations.
                - **ALPN (Application-Layer Protocol Negotiation):** Allows client and server to agree on `h2` (HTTP/2) or `http/1.1` inside the TLS handshake itself, avoiding an extra round trip.
                - **AEAD (Authenticated Encryption with Associated Data):** Primitives like AES-GCM and ChaCha20-Poly1305 simultaneously encrypt plaintext and compute an authentication tag over both ciphertext and unencrypted TLS record headers.
                """
            )

    st.subheader("Supported TLS Protocol Version Matrix")
    st.dataframe(
        pd.DataFrame(mod1["version_matrix"]),
        use_container_width=True,
        hide_index=True,
    )

# ---------------------------------------------------------------------------
# 3. HANDSHAKE ANALYSIS
# ---------------------------------------------------------------------------
with tabs[2]:
    st.subheader("Wire-Level ClientHello vs. ServerHello Comparison")
    ch = mod2.get("client_hello", {})
    sh = mod2.get("server_hello", {})

    if not mod2.get("success"):
        st.warning(
            f"Raw ServerHello could not be fully parsed ({mod2.get('error') or mod2.get('alert')}). "
            "Some strict middleboxes or non-standard ports reject custom handshakes."
        )

    comp_rows = [
        {
            "Handshake Parameter": "TLS Version",
            "Client Offered (ClientHello)": ", ".join(ch.get("supported_versions", [])),
            "Server Selected (ServerHello)": sh.get("negotiated_version", "N/A"),
        },
        {
            "Handshake Parameter": "Cipher Suite",
            "Client Offered (ClientHello)": f"{len(ch.get('cipher_suites', []))} suites (e.g. {', '.join(ch.get('cipher_suites', [])[:3])}...)",
            "Server Selected (ServerHello)": sh.get("selected_cipher_suite", "N/A"),
        },
        {
            "Handshake Parameter": "Key-Exchange Named Group",
            "Client Offered (ClientHello)": ", ".join(ch.get("supported_groups", [])),
            "Server Selected (ServerHello)": sh.get("selected_group", "N/A"),
        },
        {
            "Handshake Parameter": "SNI (Server Name Indication)",
            "Client Offered (ClientHello)": ch.get("sni", "N/A"),
            "Server Selected (ServerHello)": "Acknowledged implicitly (or in EncryptedExtensions)",
        },
        {
            "Handshake Parameter": "ALPN Protocol",
            "Client Offered (ClientHello)": ", ".join(ch.get("alpn_offered", [])),
            "Server Selected (ServerHello)": sh.get("selected_alpn") or f"{neg.get('alpn_protocol')} (via EncryptedExtensions in TLS 1.3)",
        },
        {
            "Handshake Parameter": "Signature Algorithms",
            "Client Offered (ClientHello)": ", ".join(ch.get("signature_algorithms", [])[:5]) + "...",
            "Server Selected (ServerHello)": "Used in CertificateVerify (Encrypted in TLS 1.3)",
        },
    ]
    st.dataframe(pd.DataFrame(comp_rows), use_container_width=True, hide_index=True)

    col_hs1, col_hs2 = st.columns(2)
    with col_hs1:
        st.markdown("**Observed Wire Handshake Messages & Visibility**")
        if mod2.get("handshake_messages"):
            st.dataframe(
                pd.DataFrame(mod2["handshake_messages"]),
                use_container_width=True,
                hide_index=True,
            )
    with col_hs2:
        st.markdown("**ServerHello Extensions Parsed from Wire**")
        if sh.get("extensions"):
            ext_df = pd.DataFrame(
                [
                    {
                        "Extension": e["name"],
                        "Wire ID": e["type_hex"],
                        "Length (B)": e["length"],
                        "Decoded Value": str(e["parsed"]),
                    }
                    for e in sh["extensions"]
                ]
            )
            st.dataframe(ext_df, use_container_width=True, hide_index=True)

    with st.expander("TLS 1.3 Encryption Boundary: Publicly Visible vs. Encrypted Handshake Messages"):
        st.markdown(
            """
            In **TLS 1.3 (RFC 8446)**, confidentiality begins immediately after `ServerHello`:
            1. **Publicly Visible (Plaintext):** `ClientHello` and `ServerHello` (including `supported_versions` and `key_share`) travel in cleartext so both endpoints can compute the shared ECDHE secret.
            2. **Encrypted under Handshake Traffic Secrets:** `EncryptedExtensions` (which hides ALPN and SNI acknowledgment), `Certificate` (hiding server identity from passive observers), `CertificateVerify`, and `Finished` are wrapped inside TLS Application Data records (`ContentType = 23`). Inspecting them on the wire requires the endpoint's `SERVER_HANDSHAKE_TRAFFIC_SECRET` (e.g., via `SSLKEYLOGFILE`).
            """
        )

# ---------------------------------------------------------------------------
# 4. CERTIFICATE FORENSICS
# ---------------------------------------------------------------------------
with tabs[3]:
    st.subheader("X.509 Certificate Chain & Signature Forensics")

    if mod3.get("chain_issues"):
        for issue in mod3["chain_issues"]:
            st.error(issue)
    else:
        st.success(
            f"Chain verified against OS trust store ({mod3['chain_length']} certificates) and leaf SAN matches '{meta['hostname']}'."
        )

    for cert_item in mod3.get("chain", []):
        with st.expander(
            f"[{cert_item['role']}] {cert_item['subject']} — {cert_item['public_key']['curve_or_params']}",
            expanded=(cert_item["position"] == 0),
        ):
            cc1, cc2 = st.columns(2)
            with cc1:
                st.write(f"**Subject:** `{cert_item['subject']}`")
                st.write(f"**Issuer:** `{cert_item['issuer']}`")
                st.write(f"**Serial Number (Hex):** `{cert_item['serial_number_hex']}`")
                st.write(f"**Validity Window:** `{cert_item['not_before']}` → `{cert_item['not_after']}`")
                st.write(f"**Days Remaining:** `{cert_item['days_remaining']} days` (Expired: `{cert_item['is_expired']}`)")
            with cc2:
                pk = cert_item["public_key"]
                st.write(f"**Public-Key Algorithm:** `{pk['algorithm']}`")
                st.write(f"**Key Size / Curve:** `{pk['curve_or_params']}` ({pk['strength_assessment']})")
                st.write(f"**Certificate Signature Algorithm:** `{cert_item['signature_algorithm']}`")
                st.write(f"**Signature Hash:** `{cert_item['signature_hash']}`")
                st.write(f"**Cryptographic Signature Check:** `{cert_item['signature_verification']['detail']}`")
                st.write(f"**SHA-256 Fingerprint:** `{cert_item['sha256_fingerprint']}`")

            if cert_item["sans"]:
                st.write(f"**Subject Alternative Names (SANs):** `{', '.join(cert_item['sans'][:25])}`")

    with st.expander("Cryptographic Concept: Certificate Signing vs. TLS Symmetric Encryption"):
        st.markdown(
            """
            - **Certificate Signature Algorithm (Asymmetric — e.g., ECDSA-SHA256 or RSA-PSS-SHA256):** Used *offline* by the Certificate Authority (CA) to sign the X.509 certificate, and *during the handshake* by the server to prove identity. Asymmetric operations are computationally expensive and protect authentication, not bulk HTTP payloads.
            - **TLS Symmetric Encryption Algorithm (e.g., AES-128-GCM or ChaCha20-Poly1305):** Uses a fast ephemeral shared secret derived during the handshake to encrypt gigabytes of application traffic at high throughput.
            """
        )

# ---------------------------------------------------------------------------
# 5. KEY EXCHANGE
# ---------------------------------------------------------------------------
with tabs[4]:
    st.subheader("Controlled Experiment: Ephemeral Server Key-Share Freshness")
    st.write(mod4.get("freshness_assessment", ""))

    trials_df = pd.DataFrame(
        [
            {
                "Trial #": t["trial"],
                "Handshake Success": t["success"],
                "TLS Version": t["negotiated_version"],
                "Selected Group": t["selected_group"],
                "Key Share Length (Bytes)": t["key_share_length_bytes"],
                "Public Key Share (Wire Hex Preview)": t["key_share_preview"],
            }
            for t in mod4.get("trials", [])
        ]
    )
    st.dataframe(trials_df, use_container_width=True, hide_index=True)

    st.subheader("Session Resumption & Session Ticket Observation")
    res_info = mod4.get("session_resumption", {})
    rc1, rc2, rc3, rc4 = st.columns(4)
    rc1.metric("Session Object Captured", str(res_info.get("session_captured")))
    rc2.metric("2nd Connection Resumed", str(res_info.get("second_connection_reused")))
    rc3.metric("Session Ticket Observed", str(res_info.get("session_ticket_observed")))
    rc4.metric("Ticket Lifetime Hint", f"{res_info.get('ticket_lifetime_hint_seconds')} s")

    st.subheader("TLS 1.3 HKDF Key Schedule & RFC 8448 Test Vector Validation")
    if hkdf_ref.get("self_test_passed"):
        st.success(
            f"Local HKDF-Extract & HKDF-Expand-Label implementation verified against **{hkdf_ref['vector_source']}**."
        )
    st.dataframe(
        pd.DataFrame(hkdf_ref["key_schedule_overview"]),
        use_container_width=True,
        hide_index=True,
    )
    with st.expander("View Computed RFC 8448 SHA-256 HKDF Test Vector Values"):
        st.code(
            "\n".join([
                f"Early Secret (Computed):   {hkdf_ref['early_secret_computed']}",
                f"Early Secret (RFC 8448):   {hkdf_ref['early_secret_expected']}",
                f"Derived Secret (Computed): {hkdf_ref['derived_secret_computed']}",
                f"Derived Secret (RFC 8448): {hkdf_ref['derived_secret_expected']}",
            ]),
            language="text",
        )

# ---------------------------------------------------------------------------
# 6. BEHAVIOURAL ANALYSIS
# ---------------------------------------------------------------------------
with tabs[5]:
    st.subheader("Controlled Handshake Perturbation Experiments")
    exp_rows = []
    for exp in mod5.get("experiments", []):
        exp_rows.append(
            {
                "Experiment": exp["experiment"],
                "Success": exp["success"],
                "Negotiated Version": exp["negotiated_version"],
                "Selected Cipher": exp["selected_cipher"],
                "Selected Group": exp["selected_group"],
                "HRR Triggered": exp["hrr_triggered"],
                "Server Extension Order": " -> ".join(exp["server_extension_order"]),
            }
        )
    st.dataframe(pd.DataFrame(exp_rows), use_container_width=True, hide_index=True)

    st.subheader("Multi-IP Endpoint Cryptographic Comparison")
    st.dataframe(
        pd.DataFrame(mod5.get("endpoint_comparisons", [])),
        use_container_width=True,
        hide_index=True,
    )

    st.subheader("Probable TLS Implementation Characteristics (Heuristic Inference)")
    st.write(f"- **Cipher Selection Behavior:** {mod5.get('cipher_preference_behavior')}")
    st.write(f"- **GREASE (RFC 8701) Tolerance:** {mod5.get('grease_tolerant')}")
    st.write(f"- **Post-Quantum Hybrid (`X25519MLKEM768`) Active:** {mod5.get('pqc_hybrid_observed')}")
    for clue in mod5.get("implementation_clues", []):
        st.info(clue)

# ---------------------------------------------------------------------------
# 7. CRYPTOGRAPHIC INTELLIGENCE
# ---------------------------------------------------------------------------
with tabs[6]:
    st.subheader("Cross-Module Cryptographic Intelligence Findings")
    for item in findings:
        conf = item.get("confidence", "Unknown")
        badge_cls = {
            "High": "badge-high",
            "Medium": "badge-medium",
            "Low": "badge-low",
        }.get(conf, "badge-unknown")

        st.markdown(
            f"""
            <div class="finding-card">
              <div class="{badge_cls}">[{conf} Confidence] &bull; {item.get('evidence_type')} &bull; {item.get('category')}</div>
              <h4 style="margin:6px 0;">{item.get('title')}</h4>
              <p style="margin:4px 0;"><strong>Supporting Evidence:</strong> {item.get('evidence')}</p>
              <p style="margin:4px 0;">{item.get('explanation')}</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

# ---------------------------------------------------------------------------
# 8. VISUAL ANALYTICS
# ---------------------------------------------------------------------------
with tabs[7]:
    st.subheader("Interactive Cryptographic Visualizations")

    vcol1, vcol2 = st.columns(2)

    # Chart 1: TLS Version Support Comparison
    with vcol1:
        vm_df = pd.DataFrame(mod1["version_matrix"])
        vm_df["Support Score"] = vm_df["supported"].apply(lambda x: 1 if x else 0)
        fig_ver = px.bar(
            vm_df,
            x="version",
            y="Support Score",
            color="status",
            title="TLS Protocol Version Support Matrix",
            color_discrete_map={
                "Supported": "#10b981",
                "Rejected / Unsupported": "#334155",
                "Client OpenSSL Unsupported": "#475569",
                "Connection Error": "#ef4444",
            },
        )
        fig_ver.update_layout(
            template="plotly",
            yaxis=dict(tickvals=[0, 1], ticktext=["Unsupported", "Supported"]),
        )
        st.plotly_chart(fig_ver, use_container_width=True)

    # Chart 2: Certificate Chain Validity Timeline
    with vcol2:
        chain_list = mod3.get("chain", [])
        if chain_list:
            tl_rows = [
                {
                    "Certificate": f"{c['role']} ({c['public_key']['algorithm']})",
                    "Start": c["not_before"],
                    "End": c["not_after"],
                    "Days Remaining": c["days_remaining"],
                }
                for c in chain_list
            ]
            tl_df = pd.DataFrame(tl_rows)
            fig_tl = px.timeline(
                tl_df,
                x_start="Start",
                x_end="End",
                y="Certificate",
                color="Days Remaining",
                title="X.509 Certificate Chain Validity Timeline",
                color_continuous_scale="Tealgrn",
            )
            fig_tl.update_layout(
                template="plotly",
            )
            st.plotly_chart(fig_tl, use_container_width=True)

    vcol3, vcol4 = st.columns(2)

    # Chart 3: Captured TLS Record-Size Distribution
    with vcol3:
        recs = mod2.get("records_observed", [])
        if recs:
            rec_df = pd.DataFrame(recs)
            rec_df["Record Label"] = rec_df.apply(
                lambda r: f"#{r['record_index']} {r['content_type'].split(' ')[0]}", axis=1
            )
            fig_rec = px.bar(
                rec_df,
                x="Record Label",
                y="payload_length",
                color="content_type",
                title="Captured Server TLS Handshake Record Sizes (Bytes)",
                labels={"payload_length": "Payload Size (Bytes)"},
            )
            fig_rec.update_layout(
                template="plotly",
            )
            st.plotly_chart(fig_rec, use_container_width=True)
        else:
            st.info("No raw TLS records were captured for record-size plotting.")

    # Chart 4: Cipher-Suite & Key Strength Composition
    with vcol4:
        comp_metrics = pd.DataFrame(
            [
                {
                    "Primitive": "Symmetric Cipher Key",
                    "Bits": decomp.get("key_length_bits") or 0,
                    "Detail": f"{decomp.get('symmetric_cipher')} ({decomp.get('encryption_mode')})",
                },
                {
                    "Primitive": "Leaf Certificate Public Key",
                    "Bits": leaf.get("public_key", {}).get("key_size_bits") or 0,
                    "Detail": leaf.get("public_key", {}).get("curve_or_params", ""),
                },
                {
                    "Primitive": "Ephemeral Server Key Share",
                    "Bits": (mod2.get("server_hello", {}).get("selected_key_share_len") or 0) * 8,
                    "Detail": mod2.get("server_hello", {}).get("selected_group") or "N/A",
                },
            ]
        )
        fig_bits = go.Figure(
            data=[
                go.Bar(
                    x=comp_metrics["Primitive"],
                    y=comp_metrics["Bits"],
                    text=comp_metrics["Detail"],
                    textposition="auto",
                    marker_color=["#38bdf8", "#10b981", "#6366f1"],
                )
            ]
        )
        fig_bits.update_layout(
            title="Cryptographic Primitive Bit-Lengths (Wire & Certificate)",
            yaxis_title="Length (Bits)",
            template="plotly",
        )
        st.plotly_chart(fig_bits, use_container_width=True)

# ---------------------------------------------------------------------------
# 9. RAW EVIDENCE
# ---------------------------------------------------------------------------
with tabs[8]:
    st.subheader("Raw Forensics Telemetry (JSON)")
    st.json(bundle)

# ---------------------------------------------------------------------------
# 10. CRYPTOGRAPHIC VULNERABILITY ASSESSMENT
# ---------------------------------------------------------------------------
with tabs[9]:
    st.subheader("Evidence-Driven Cryptographic Vulnerability Assessment")
    st.caption(vulnerability_assessment.get("methodology", "Assessment data is unavailable for this saved scan."))
    summary = vulnerability_assessment.get("summary", {})
    st.metric("Overall Cryptographic Posture", vulnerability_assessment.get("overall_posture", "Unknown"))
    st.caption(
        f"{summary.get('finding_count', 0)} rule-triggered finding(s) · "
        f"Coverage: {summary.get('coverage_status', 'Unknown')}"
    )

    distribution = summary.get("severity_distribution", {})
    severity_rows = [
        {"Severity": severity, "Findings": distribution.get(severity, 0)}
        for severity in ("Critical", "High", "Medium", "Low", "Informational")
    ]
    assessment_col1, assessment_col2 = st.columns(2)
    with assessment_col1:
        st.markdown("**Severity distribution**")
        st.bar_chart(pd.DataFrame(severity_rows).set_index("Severity"))
    with assessment_col2:
        st.markdown("**Affected components**")
        st.dataframe(
            pd.DataFrame(
                [
                    {"Component": name, "Findings": count}
                    for name, count in summary.get("affected_components", {}).items()
                ],
                columns=["Component", "Findings"],
            ),
            use_container_width=True,
            hide_index=True,
        )
        st.markdown("**Vulnerability / attack categories**")
        st.dataframe(
            pd.DataFrame(
                [
                    {"Category": name, "Findings": count}
                    for name, count in summary.get("vulnerability_categories", {}).items()
                ],
                columns=["Category", "Findings"],
            ),
            use_container_width=True,
            hide_index=True,
        )

    st.markdown("### Findings")
    assessment_findings = vulnerability_assessment.get("findings", [])
    if not assessment_findings:
        st.info("No rule-triggering weakness was observed. Review coverage and unknown evidence before interpreting this as a secure result.")
    for finding in assessment_findings:
        title = (
            f"{finding.get('severity', 'Informational')} · "
            f"{finding.get('vulnerability_name', 'Assessment finding')} "
            f"({finding.get('confidence_level', 'Unknown')} confidence)"
        )
        with st.expander(title):
            st.write(f"**Rule ID:** {finding.get('rule_id', 'Unknown')}")
            st.write(f"**Vulnerability category:** {finding.get('vulnerability_category', 'Unknown')}")
            st.write(f"**Affected component:** {finding.get('affected_component', 'Unknown')}")
            st.write(f"**Observed parameter:** {finding.get('observed_parameter', 'Unknown')}")
            st.write(f"**Expected secure configuration:** {finding.get('expected_secure_configuration', 'Not Assessed')}")
            st.write(f"**Assessment status:** {finding.get('assessment_status', 'Unknown')}")
            st.write(f"**Evidence classification:** {finding.get('evidence_classification', 'Unknown')}")
            st.write(f"**Attack category:** {finding.get('attack_category', 'Not Assessed')}")
            st.write(f"**Technical explanation:** {finding.get('technical_explanation', '')}")
            st.write(f"**Rule condition:** {finding.get('rule_condition', 'Not available')}")
            st.write("**Remediation recommendations**")
            for recommendation in finding.get("remediation_recommendations", []):
                st.markdown(f"- {recommendation}")
            st.write("**Standards and references:**")
            st.json(finding.get("standards_references", []))
            st.write("**Applicable CVE records:**")
            st.json(finding.get("applicable_cves", []))
            st.write("**Supporting evidence:**")
            st.json(finding.get("evidence", {}))

    st.markdown("### Cryptographic Attack Surface Analysis")
    st.caption("Attack categories describe conditional or theoretical relevance; they do not claim that exploitation is possible.")
    for surface in vulnerability_assessment.get("cryptographic_attack_surface", []):
        with st.expander(f"{surface.get('attack_category', 'Attack category')} — {surface.get('relevance', 'Unknown')}"):
            st.write(f"**Necessary preconditions:** {surface.get('necessary_preconditions', 'Unknown')}")
            st.write(f"**Observed evidence:** {surface.get('observed_evidence', 'Unknown')}")
            st.write(f"**Limitations:** {surface.get('limitations', 'Not Assessed')}")

    st.markdown("### Assessment Coverage and Unknowns")
    coverage = vulnerability_assessment.get("coverage", {})
    st.dataframe(
        pd.DataFrame(
            [
                {"Area": area.replace("_", " ").title(), **details}
                for area, details in coverage.items()
            ],
            columns=["Area", "status", "detail"],
        ),
        use_container_width=True,
        hide_index=True,
    )
    for limitation in vulnerability_assessment.get("limitations", []):
        st.caption(f"• {limitation}")
