# VeriShield B2B2C Revenue & Sustainability Model

VeriShield is built on an explicit economic covenant: **older adults (50+) and their families never pay, never see an advertisement, and never have their personal data monetized.**

Fraud against seniors is a multi-billion-dollar institutional liability for retail banks, telecom operators, insurers, and public health/social-welfare systems. VeriShield aligns incentives cleanly by letting institutions fund world-class, 100% offline consumer protection while keeping the consumer app permanently free and ad-free.

---

## 1. The Consumer Promise (Enforced in Code & CI)

| Forbidden Pattern | Engineering Enforcement |
|---|---|
| **Advertising / Ad SDKs** | **Zero** ad SDK dependencies in Android Gradle or iOS XcodeGen/SwiftPM. An anti-scam app that serves third-party ad networks introduces the very attack vector it exists to stop. |
| **Paywalls / Consumer Subscriptions** | **Zero** Google Play Billing or Apple StoreKit paywall flows. Every core guard (Screen Shield, Link Guard, Call Shield, Voice Guard, 125 languages) is unlocked for every consumer by default. |
| **Fear-Based Upsells / Dark Patterns** | **Zero** "Upgrade to unlock AI protection" screens or degraded free tiers. |
| **Data Brokerage** | **Zero** sale or sharing of call audio, screen frames, contacts, or browsing history. |

---

## 2. Three Institutional Sustainability Pillars

```mermaid
flowchart LR
    subgraph Institutional["Institutional Sponsors & Public Grants"]
        BANK["Banks, Telcos, Insurers & Senior Centers"]
        SOC["Enterprise Fraud & Threat Ops Teams"]
        GRANT["HK Gerontech & Public-Interest Grants"]
    end

    subgraph Mechanisms["Cryptographically Verified Offline Mechanisms"]
        QR["Offline Ed25519 Partner Pass QR (verishield_verify_partner_qr)"]
        FEED["Ed25519-Signed Enterprise Threat Feed (.vsfeed)"]
        IMPACT["Privacy-Preserving Impact Summary (settings_impact)"]
    end

    subgraph Consumer["100% Free, Ad-Free Consumer App"]
        SENIOR["Older Adults (50+) & Families (125 Languages, Airplane-Mode Ready)"]
    end

    BANK -->|"Annual Seat / Community Sponsorship"| QR
    SOC -->|"Enterprise Threat-Feed License"| FEED
    GRANT -->|"Public-Interest Gerontech Funding"| IMPACT

    QR -->|"Offline Verification (Zero Phone-Home)"| SENIOR
    FEED -->|"Offline Signed Updates"| SENIOR
    IMPACT -->|"Opt-In Aggregate Grant Reporting"| GRANT
```

---

### Pillar 1: B2B2C Partner Passes (Banks, Telcos, Insurers & Senior Centers)

Retail banks (facing Authorized Push Payment / APP fraud reimbursement rules), mobile carriers, elder-care insurers, and Hong Kong senior community centers sponsor VeriShield deployments for their customers and members.

#### How Partner Passes Work 100% Offline

1. **Cryptographic Issuance**: VeriShield issues each sponsoring institution a compact, **RFC 8032 Ed25519-signed Partner Pass** encoded as a printable QR code or short code (`settings_partner_code`):
   ```text
   VS1:<base64url_json_payload>.<base64url_ed25519_signature>
   ```
2. **Signed Payload Fields**:
   - `partner_id`: Unique institutional identifier (e.g., `hk-bank-demo`, `hkcss-senior-center`)
   - `partner_name`: Localized organization name rendered alongside `partner_badge_prefix` (*"Protected with Partner …"*)
   - `tier`: Sponsorship class (`community_center`, `bank_retail`, `telco_carrier`, `insurer`)
   - `issued_at` / `expires_at`: UTC epoch bounds
   - `helpline_label` / `helpline_number` *(optional)*: Verified institutional fraud hotline (e.g., bank 24/7 anti-fraud desk) surfaced as a one-tap safe action
3. **Zero-Network Verification (`verishield-enterprise`)**:
   - `verishield_verify_partner_qr(qr_ptr)` verifies the Ed25519 signature strictly offline against pinned root public keys compiled into `verishield-enterprise`.
   - A volunteer at a Hong Kong elderly community center can print a single Partner Pass QR poster; seniors can scan it **even in Airplane Mode** with zero account registration, zero license server ping, and zero personal data shared with the partner.

#### Institutional Value Proposition

- **Retail Banks**: Measurable reduction in AI-assisted APP fraud, deepfake CEO/relative transfer scams, and spoofed bank-login ad clicks—directly lowering customer reimbursement losses and supporting HKMA anti-scam compliance.
- **Telecom Carriers**: Value-added scam protection bundled with senior mobile plans (`+852` spoofing defense + offline Call Shield) reducing customer churn and support call volume.
- **Senior Centers & NGOs**: Turnkey digital-safety workshops with zero per-senior friction, printed QR activation, and full `zh-HK` / Cantonese + 125-language support.

---

### Pillar 2: Ed25519-Signed Enterprise Threat-Feed Licensing (`.vsfeed`)

Financial institutions, telcos, and security operations centers license **VeriShield Threat Feeds (`.vsfeed`)**—curated, cryptographically signed threat intelligence bundles covering active AI scam ad campaigns, spoofed caller-ID prefixes, homoglyph lookalike domains, and emerging regional voice/semantic scam patterns.

#### `.vsfeed` Security & Integrity Specification

| Property | Specification |
|---|---|
| **Format** | Deterministic versioned bundle (JSON/binary envelope + detached 64-byte Ed25519 signature) verified by `verishield-enterprise` |
| **Cryptographic Trust** | Pure-Rust RFC 8032 Ed25519 signature verification against pinned signing keys (zero TLS/PKI runtime dependency for validation) |
| **Anti-Rollback Protection** | Monotonic `sequence_number` + `expires_at` timestamp; devices reject downgraded or tampered feeds |
| **Zero-PII IOC Storage** | Scam domains and spoofed numbers are stored as domain prefixes or salted SHA-256 digests—never plaintext user records |
| **Offline Continuity** | Consumer devices sync signed `.vsfeed` snapshots opportunistically when online (or via partner MDM/community Wi-Fi) and retain full protection offline indefinitely |

Enterprise licensing revenue directly funds continuous red-teaming, 1,200+ adversarial benchmark expansion, and new regional language scam heuristics—creating a virtuous cycle where enterprise fraud defense subsidizes free protection for every senior worldwide.

---

### Pillar 3: Hong Kong Gerontech Grants & Public-Interest Impact Funding

VeriShield's Hong Kong-first launch is purpose-built to align with public-interest Gerontech and digital-inclusion grant frameworks:

- **Innovation and Technology Fund for Application in Elderly and Rehabilitation Care (I&T Fund / HKCSS Gerontech)**: Subsidizes elderly service units deploying proven gerontechnology products to protect seniors' financial and psychological well-being.
- **Social Innovation and Entrepreneurship Development Fund (SIE Fund)**: Supports scalable, poverty- and vulnerability-reducing interventions protecting low-income seniors from devastating life-savings fraud.
- **Cyberport / HKSTP & Global Digital Safety Grants**: Supports open-source AI forensics research, 125-language accessibility localization, and independent academic audits.

#### Grant-Ready Privacy-Preserving Impact Metrics (`settings_impact`)

Public grants require verifiable real-world impact without compromising senior privacy. VeriShield maintains strictly local counters (`summary_ai_flagged`, `summary_links_blocked`, `summary_calls_screened`) surfaced transparently in **Protection Impact Summary** (`settings_impact`).

For institutional pilots and grant evaluations, participants or partner centers may optionally export **purely aggregate, non-identifying impact counts** (e.g., *"428 AI scam ad links blocked across District X in Q3"*). No individual device ID, phone number, screenshot, or audio clip is ever included.

---

## 3. Opt-In Anonymized Salted-Hash Telemetry Boundary

To keep `.vsfeed` threat intelligence fresh against newly launched scam campaigns without sacrificing user privacy:

- **Default State**: **OFF** (`settings_telemetry = false`).
- **Mechanism**: Only if a user explicitly toggles on *Anonymous Scam Protection Sharing* (`settings_telemetry`), the device contributes one-way, epoch-salted SHA-256 digests of confirmed scam indicators (e.g., hashed lookalike hostnames or spoofed prefix buckets)—never raw media, audio, transcripts, full URLs, or personal identifiers.
- Full cryptographic and regulatory boundaries are documented in [`docs/OFFLINE_AND_PRIVACY.md`](OFFLINE_AND_PRIVACY.md).

---

## 4. Long-Term Anti-Enshittification Safeguards

1. **Apache-2.0 Open-Source Core**: Both `core-rust/` and `reference-python/` are openly auditable so banks, regulators, and independent researchers can verify zero hidden monetization hooks.
2. **Automated Build & Dependency Gates**: CI enforces zero external `crates.io` dependencies in `core-rust/`, zero TTS strings across 125 languages, and clean Android/iOS builds without ad or consumer billing SDKs.
3. **Consumer Protection Decoupled from Account or Partner Status**: Even if a Partner Pass expires or a user never signs in, **every AI scam shield continues running at 100% capability offline**.
