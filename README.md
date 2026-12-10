# TLS Cryptographic Forensics Engine

A local Streamlit application that examines the public TLS/HTTPS configuration of a host and explains what it observes. It goes beyond a simple “secure / insecure” grade by inspecting handshake details, certificate properties, key exchange, and differences between controlled connection attempts.

The scanner uses Python’s networking and TLS libraries, a small raw TLS handshake parser, and the `cryptography` package. Results are presented in a dashboard and can be exported as JSON, HTML, or PDF.

> **Scope:** This tool makes a limited number of ordinary TCP connections and TLS handshakes. Use it only on systems you own or are authorized to assess. It does not exploit services or attempt to obtain private keys or session secrets.

## What it does

For a domain or URL, the application:

1. Resolves DNS records and chooses a resolved address for the primary connection.
2. Negotiates TLS using the local Python/OpenSSL TLS client and checks a range of TLS versions.
3. Sends a separate, deliberately constructed ClientHello and parses the publicly visible ServerHello and TLS records.
4. Retrieves and examines the server certificate chain where the Python/OpenSSL version makes it available.
5. Repeats handshakes and changes selected ClientHello offers to compare server responses.
6. Combines observations into findings with evidence type, explanation, and confidence.

The application does not send an HTTP request or inspect the website’s page content. A URL path is not used for the TLS connection; the hostname and optional port are used.

## What is analyzed and how

| Area | Parameters shown | How the application obtains them |
|---|---|---|
| **Target and DNS** | Normalized hostname, port, IPv4 A records, IPv6 AAAA records, CNAME records, primary connected IP | Parses the supplied URL/domain, queries DNS with `dnspython`, and uses the operating system resolver as an IP-address fallback if the DNS queries return no IP addresses. |
| **TLS connection** | Negotiated TLS version, cipher suite, cipher-reported secret bits, ALPN, TLS compression, connected IP, local OpenSSL version | Makes a verified TLS connection with Python `ssl`, sends the hostname as SNI, and offers `h2` and `http/1.1` using ALPN. Values describe the connection made by this scanner; another client or endpoint may negotiate differently. |
| **Version support** | Whether TLS 1.0, 1.1, 1.2, and 1.3 handshakes succeed, and the cipher returned for a successful probe | Makes a separate connection for each version, setting the client’s minimum and maximum version to that version. TLS 1.0/1.1 probes may lower the local OpenSSL security level to make the test possible. A failure can reflect client/OpenSSL restrictions, network errors, or server rejection; it is not always proof that the server does not support a version. |
| **ClientHello** | Client-offered cipher suites, supported versions and groups, signature algorithms, SNI, ALPN, key-share offer, GREASE marker | Builds and sends a raw ClientHello over a TCP socket. The dashboard identifies these as client offers—not as settings selected by the server. |
| **ServerHello and records** | Selected version and cipher suite, selected group/key share where visible, HelloRetryRequest, ServerHello extension names/order, record content types and payload sizes, alerts | Reads a bounded number of TLS records and parses plaintext handshake records. In TLS 1.2, it also attempts to parse a plaintext ECDHE `ServerKeyExchange`. |
| **Certificate chain** | Subject, issuer, serial number, validity dates, days remaining, DNS Subject Alternative Names (SANs), public-key algorithm and size/curve, signature algorithm/hash, SHA-256 fingerprint | Opens a TLS connection and decodes the certificate bytes with `cryptography`. It requests the unverified chain when supported by the Python/OpenSSL build; otherwise it may only have the leaf certificate. |
| **Certificate checks** | OS trust-store verification, hostname-to-DNS-SAN match, chain issuer/subject continuity, selected certificate signature checks, expiration/not-yet-valid status, simple weak-algorithm flags | Performs a separate verified TLS connection, checks the leaf DNS SAN against the requested hostname, and verifies certificate signatures between transmitted chain certificates when possible. The strength labels use simple rules, such as RSA below 2048 bits and EC below 256 bits being marked weak. |
| **Repeated key shares** | Number of successful trials with captured shares, unique/repeated public shares, group and share length | Sends multiple independent raw ClientHellos and compares the server’s publicly returned key-share bytes (or TLS 1.2 ECDHE public parameters when available). The application never attempts to derive a private key from these values. |
| **Session resumption** | Whether a Python `SSLSession` was captured, whether the next connection was resumed, whether a ticket was reported, ticket lifetime hint | Makes two TLS connections using Python’s session interface. Ticket visibility and resumption depend on the server, TLS version, and Python/OpenSSL behavior. A missing ticket or unsuccessful resumption is not, by itself, proof that resumption is disabled. |
| **Behavioral probes** | Cipher choice under reordered offers, TLS 1.2-only response, group response when only P-256/P-384 are offered, GREASE response, possible hybrid-group signal | Sends a small set of custom ClientHellos with changed cipher, version, or group offers. It also compares up to four resolved IP addresses. These are limited observations, not an exhaustive compatibility or downgrade test. |
| **Cryptographic decomposition** | Key exchange, authentication description, symmetric algorithm, mode, key length, hash/KDF description, AEAD status | Derives explanatory labels from the negotiated cipher suite and TLS version. In TLS 1.3, the cipher-suite name does not identify authentication or the key-exchange group; those are separate handshake choices. |
| **TLS 1.3 key schedule** | Early/derived secret test-vector values, key-schedule stages, traffic-key and nonce construction explanation | Computes local HKDF values and checks them against the included RFC 8448 reference values. This validates the sample calculation; it does not calculate the target’s real traffic keys. |
| **Correlated findings** | Forward-secrecy observations, certificate/cipher relationship, AEAD use, legacy protocol/certificate warnings, endpoint consistency, implementation clues, confidence | Combines results from the modules. Each finding labels its evidence as directly observed, mathematically derived, or inferred, and assigns High, Medium, Low, or Unknown confidence. Implementation-family labels are heuristic clues, not identification. |

### TLS 1.3 visibility

The ClientHello and ServerHello are normally visible in the handshake captured by this tool. After ServerHello, TLS 1.3 encrypts handshake messages such as EncryptedExtensions, Certificate, CertificateVerify, and Finished. The scanner can identify an encrypted record boundary, but cannot read its protected contents without traffic secrets. It does not collect or use those secrets.

The key-schedule section explains the protocol’s HKDF stages and nonce construction from public TLS specifications. These are educational protocol descriptions and a local test-vector check, not a reconstruction of a scanned session’s secrets.

### Interpreting observations

- **Observed** means the value was returned by DNS, a TLS API, a certificate, or a parsed plaintext handshake record.
- **Derived** means it was calculated from observed values or from a published protocol formula.
- **Inferred** means it is a possible explanation based on response patterns. It can be affected by a CDN, load balancer, proxy, or TLS-terminating middlebox.
- **Unknown** means the scan did not collect enough evidence to support a conclusion.

The OS trust check uses the local machine’s configured trust store. The transmitted chain may omit a root certificate, and a chain-signature check is not a replacement for full PKI path validation. Hostname matching is checked against DNS SAN entries by the application; IP-address SAN matching is not implemented.

## Dashboard and exports

The Streamlit dashboard has ten sections:

1. **Overview** — target, resolved addresses, negotiated settings, and selected posture highlights.
2. **TLS Configuration** — cipher-suite component explanations and version-probe results.
3. **Handshake Analysis** — client offers compared with server selections, captured records, and ServerHello extensions.
4. **Certificate Forensics** — transmitted chain details and certificate checks.
5. **Key Exchange** — repeated-share experiment, resumption observations, and HKDF reference validation.
6. **Behavioural Analysis** — controlled handshake variations, IP comparison, and heuristic TLS-stack clues.
7. **Cryptographic Intelligence** — correlated evidence, explanations, and confidence levels.
8. **Visual Analytics** — charts for version probes, certificate validity, captured record sizes, and key-size summaries when the relevant data exists.
9. **Raw Evidence** — the complete collected report bundle as JSON.
10. **Cryptographic Vulnerability Assessment** — transparent rule-based findings, severity and coverage summaries, remediation, standards references, and a conditional attack-surface analysis.

The assessment uses existing scan observations and does not add network probes. It distinguishes observed configuration weaknesses from conditional attack scenarios, includes explicit rule conditions and supporting evidence, and reports unavailable observations as partially assessed or not assessed. The server's full accepted cipher list, server-side ticket-key lifecycle, and TLS 1.3 encrypted handshake details are not collected; absence of evidence for these areas is not treated as secure.

The application can download reports in:

- **JSON** — the complete collected analysis bundle.
- **HTML** — a standalone summary report.
- **PDF** — a formatted summary with key results and findings.

## Requirements

- Python 3.11 or newer
- Network access to the target’s DNS service and TLS port (443 by default)
- Dependencies listed in [`requirements.txt`](requirements.txt):
  - Streamlit
  - `cryptography`
  - dnspython
  - Plotly
  - Pandas
  - ReportLab

The standard-library `socket` and `ssl` modules provide DNS fallback and TLS connections; `struct`, `hashlib`, and `hmac` support the raw parser and HKDF example.

## Install and run

From the project directory:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Then open the local address printed by Streamlit, enter a domain or HTTPS URL, select the number of key-share trials, and click **Start Analysis**. A custom port can be supplied in the URL, for example `https://example.org:8443`.

If PowerShell prevents environment activation, run the commands using the virtual environment’s executable directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

## Project layout

```text
tls-forensics/
├── app.py                       # Streamlit dashboard and scan orchestration
├── scanner/
│   ├── tls_config.py            # Target parsing, DNS, version and negotiated-TLS probes
│   ├── handshake.py             # Custom ClientHello builder and raw TLS record parser
│   ├── certificate.py           # X.509 chain extraction and certificate checks
│   ├── key_exchange.py          # Repeated key-share and session-resumption probes
│   └── fingerprint.py           # Handshake variations, endpoint comparison, heuristics
├── analysis/
│   ├── crypto_analysis.py       # Cipher explanations and HKDF reference calculation
│   ├── correlation.py           # Evidence correlation and confidence-scored findings
│   └── vulnerability_assessment.py # Passive, evidence-driven cryptographic assessment rules
├── reports/
│   └── report_generator.py      # JSON, HTML, and PDF generation
└── requirements.txt
```

Focused synthetic-evidence rule tests can be run with:

```powershell
python -m unittest discover -s tests
```

## Limits and safety

- The scan is a snapshot from this machine, at this time, using its DNS behavior and Python/OpenSSL TLS implementation. DNS answers, load balancing, and server configuration can change.
- Only a bounded number of short connections are made. Some servers, firewalls, proxies, or non-standard TLS services may reject custom ClientHellos or time out.
- A failed probe is not always proof of an unsupported feature. It can also indicate client-library limits, network filtering, or a transient connection problem.
- A successful TLS-version probe means the scanner negotiated that version using its test settings; it does not describe every cipher or client configuration the server accepts.
- The raw parser focuses on ClientHello, ServerHello, TLS records, and a limited TLS 1.2 ECDHE message. It does not capture or decode a complete application session.
- Certificate-chain visibility depends on the Python/OpenSSL version and what the server transmits. The trust result also depends on the local operating system’s CA store.
- Repeated or distinct public key shares are observations from a small sample. They cannot establish how the server manages private keys internally.
- GREASE tolerance and post-quantum/hybrid support indicators reflect the specific offers and responses in these probes. They are not exhaustive capability tests.
- TLS library or vendor clues are probabilistic; CDNs and intermediaries can hide the origin server’s implementation.
- No private keys, session-ticket encryption keys, TLS traffic secrets, or protected TLS 1.3 handshake messages are recovered or decrypted.
- This tool is for learning and authorized configuration review. It is not a compliance certification, penetration test, or substitute for a full security assessment.

