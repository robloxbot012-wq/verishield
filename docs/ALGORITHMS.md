# VeriShield Detection Algorithms & Mathematical Specification

This document provides the complete mathematical and signal-processing specification for every detector implemented in `core-rust/` and mirrored identically in `reference-python/` (verified to `|rust - py| <= 1e-3`). All algorithms run **100% offline** in deterministic, zero-dependency code (`std` only in Rust; `stdlib` only in Python).

---

## 1. Signal Fusion & Decision Framework (`verishield-core`)

Every forensic analyzer outputs one or more `DetectionSignal` records with a clamped score $s_i \in [0, 1]$ and a non-negative weight $w_i \ge 0$. Non-finite values (`NaN`, $\pm\infty$) are sanitized prior to fusion.

### 1.1 Weighted Signal Fusion (`fuse_signals`)

Given signals $\{(s_i, w_i)\}_{i=1}^{n}$ where valid entries satisfy $w_i > 0$ and finite $s_i$:

$$\tilde{s}_i = \mathrm{clamp}_{[0,1]}(s_i), \qquad C = \begin{cases} 0.0 & \text{if } \sum_{i} w_i = 0 \\[6pt] \mathrm{clamp}_{[0,1]}\!\left(\dfrac{\sum_{i=1}^{n} w_i \, \tilde{s}_i}{\sum_{i=1}^{n} w_i}\right) & \text{otherwise} \end{cases}$$

### 1.2 Risk Level & Two-Stage Intervention Mapping

Fused confidence $C$ and deterministic hard indicators (such as verified C2PA generative-AI provenance or critical scam-link combinations) map to canonical `RiskLevel` and `InterventionAction`:

| Risk Level | `is_flagged()` | Typical Trigger Condition | Stage-1 / Stage-2 Action |
|---|---|---|---|
| `Safe` | `false` | Low fused score, authentic camera/voice signatures | `InterventionAction::None` |
| `Caution` | `false` | Borderline or single weak anomaly (e.g., heavy compression) | `InterventionAction::None` (logged quietly) |
| `LikelyAi` | `true` | Multi-signal forensic convergence exceeding AI threshold | Stage 1: `NotifyAiDetected` / Stage 2 (if tapped): `BlockLinkWithModal` |
| `VerifiedAi` | `true` | Explicit C2PA/JUMBF `trainedAlgorithmicMedia` or generator metadata match | Stage 1: `NotifyAiDetected` / Stage 2 (if tapped): `BlockLinkWithModal` |
| `HighRiskScam` | `true` | Flagged AI media + deceptive ad/link lure, spoofed call, or high-confidence scam semantics | Stage 1: `NotifyAiDetected` / Stage 2: `BlockLinkWithModal` |

---

## 2. Media & Image AI Forensics (`verishield-media`)

Visual inputs are converted to a normalized 8-bit / floating-point BT.601 luminance matrix $Y(r, c) \in [0, 255]$ of dimensions $H \times W$:

$$Y(r, c) = 0.299\,R(r,c) + 0.587\,G(r,c) + 0.114\,B(r,c)$$

Five complementary forensic analyzers run in parallel/sequence so that **no single adversarial evasion** (such as stripping metadata on WhatsApp/WeChat or re-compressing a JPEG) can defeat detection.

---

### 2.1 C2PA / JUMBF Provenance & Container Metadata Inspection

**Purpose**: Detect explicit cryptographic or structural AI-origin claims embedded in JPEG, PNG, WebP, or ISO BMFF containers.

**Parsing Pipeline**:
1. **JPEG `APP11` (`0xFFEB`) & ISO BMFF JUMBF Boxes**: Scans length-prefixed container segments for `jumb` (JUMBF superbox) and `jumd` (description box) headers carrying the C2PA manifest UUID (`63327061-0011-0010-8000-00aa00389b71` / ASCII markers `c2pa`, `c2pa.assertions`, `c2pa.actions`).
2. **Generative Digital Source Type Matching**: Extracts `digitalSourceType` and action assertions matching IPTC/C2PA generative URIs:
   - `trainedAlgorithmicMedia`
   - `compositeWithTrainedAlgorithmicMedia`
   - `algorithmicMedia`
3. **EXIF / XMP / PNG Text Chunks**: Inspects PNG `tEXt` / `iTXt` / `zTXt` chunks and EXIF/XMP `Software` / `CreatorTool` / `Parameters` fields for known generative tool signatures (e.g., Stable Diffusion, ComfyUI, Midjourney, DALL·E, Adobe Firefly, Flux, Sora, Veo, Imagen) while verifying the absence of authentic camera capture chains (lens/shutter/ISO/make/model consistency).

**Scoring Rule**:
- Confirmed C2PA generative assertion $\implies s_{\text{c2pa}} = 1.0$, immediately elevating the verdict to `RiskLevel::VerifiedAi`.
- Stripped metadata $\implies s_{\text{c2pa}}$ carries zero false-negative penalty; classification shifts cleanly to the four pixel-level forensic transforms below.

---

### 2.2 2D Haar Discrete Wavelet Transform (2D Haar DWT)

**Purpose**: Measure multi-scale high-frequency detail energy and diagonal isotropy. Diffusion and GAN decoders reconstruct coarse structure accurately but distort fine-scale micro-texture and diagonal high-frequency energy relative to real optical CMOS/CCD camera sensors.

**1-Level Separable 2D Haar Transform** on $Y$ (for $0 \le i < \lfloor H/2 \rfloor$, $0 \le j < \lfloor W/2 \rfloor$):

$$LL[i,j] = \frac{1}{2}\Big(Y[2i,2j] + Y[2i,2j+1] + Y[2i+1,2j] + Y[2i+1,2j+1]\Big)$$

$$LH[i,j] = \frac{1}{2}\Big(Y[2i,2j] + Y[2i,2j+1] - Y[2i+1,2j] - Y[2i+1,2j+1]\Big)$$

$$HL[i,j] = \frac{1}{2}\Big(Y[2i,2j] - Y[2i,2j+1] + Y[2i+1,2j] - Y[2i+1,2j+1]\Big)$$

$$HH[i,j] = \frac{1}{2}\Big(Y[2i,2j] - Y[2i,2j+1] - Y[2i+1,2j] + Y[2i+1,2j+1]\Big)$$

**Subband Energies & Forensic Ratios**:

$$E_{S} = \frac{1}{|S|}\sum_{i,j} S[i,j]^2, \qquad S \in \{LL, LH, HL, HH\}$$

$$R_{\text{HF}} = \frac{E_{LH} + E_{HL} + E_{HH}}{E_{LL} + E_{LH} + E_{HL} + E_{HH} + \epsilon}, \qquad \rho_{\text{diag}} = \frac{E_{HH}}{\frac{1}{2}(E_{LH} + E_{HL}) + \epsilon}$$

- **Physical Discrimination**: Over-smoothed diffusion synthesis yields abnormally depressed $R_{\text{HF}}$ and collapsed $E_{HH}$, whereas checkerboard transposed-convolution upsamplers produce anomalous spikes in $\rho_{\text{diag}}$.
- **Complexity**: $O(HW)$ arithmetic operations; zero heap allocation beyond subband accumulators.

---

### 2.3 8×8 Block Discrete Cosine Transform (8×8 DCT-II)

**Purpose**: Quantify local frequency decay, mid-to-high AC coefficient energy distribution, and block-boundary artifacts characteristic of synthetic generators and manipulated composites.

**2D Type-II DCT** on each non-overlapping level-shifted $8 \times 8$ block $B(x,y) = Y(x,y) - 128$:

$$F(u, v) = \frac{1}{4}\,\alpha(u)\,\alpha(v)\sum_{x=0}^{7}\sum_{y=0}^{7} B(x,y)\cos\!\left(\frac{(2x+1)u\pi}{16}\right)\cos\!\left(\frac{(2y+1)v\pi}{16}\right)$$

where the orthonormal scaling factor is:

$$\alpha(k) = \begin{cases} \dfrac{1}{\sqrt{2}} & k = 0 \\[6pt] 1 & 1 \le k \le 7 \end{cases}$$

**Block-Averaged Band Energies**:

Partition AC indices $(u, v) \neq (0, 0)$ by Manhattan frequency radius $k = u + v$:
- Low-frequency AC band: $\mathcal{B}_{\text{low}} = \{(u,v) : 1 \le u + v \le 4\}$
- Mid-frequency AC band: $\mathcal{B}_{\text{mid}} = \{(u,v) : 5 \le u + v \le 8\}$
- High-frequency AC band: $\mathcal{B}_{\text{high}} = \{(u,v) : 9 \le u + v \le 14\}$

$$E_{\text{band}} = \frac{1}{N_{\text{blocks}}\,|\mathcal{B}_{\text{band}}|} \sum_{b=1}^{N_{\text{blocks}}} \sum_{(u,v)\in \mathcal{B}_{\text{band}}} F_b(u,v)^2$$

$$\gamma_{\text{high/mid}} = \frac{E_{\text{high}}}{E_{\text{mid}} + \epsilon}, \qquad \gamma_{\text{mid/low}} = \frac{E_{\text{mid}}}{E_{\text{low}} + \epsilon}$$

- **Physical Discrimination**: Authentic optical imagery exhibits predictable heavy-tailed Laplacian AC decay across $\mathcal{B}_{\text{low}} \to \mathcal{B}_{\text{mid}} \to \mathcal{B}_{\text{high}}$. Synthetic diffusion images exhibit steep high-band truncation (unnaturally low $\gamma_{\text{high/mid}}$) or periodic frequency-grid artifacts (spurious spikes at fixed $(u, v)$ bins).
- **Complexity**: Implemented as two separable 1D 8-point DCT passes per block ($O(HW)$ overall, $<2\text{ ms}$ on mobile ARM64).

---

### 2.4 2D Fast Fourier Transform (2D-FFT) Radial Power Spectral Density (PSD)

**Purpose**: Detect deviations from the natural-image $1/f^{\alpha}$ power law and uncover periodic upsampling peaks in the frequency domain.

**Windowed 2D DFT** on a zero-mean $N \times N$ center/tiled grayscale patch (power-of-two $N$, e.g., $N = 64$ or $128$):

$$w(n) = \frac{1}{2}\!\left(1 - \cos\!\left(\frac{2\pi n}{N - 1}\right)\right), \qquad I_w(x,y) = \big(Y(x,y) - \mu_Y\big)\,w(x)\,w(y)$$

$$\hat{I}(u, v) = \sum_{x=0}^{N-1}\sum_{y=0}^{N-1} I_w(x,y)\,\exp\!\left(-i 2\pi \left(\frac{ux}{N} + \frac{vy}{N}\right)\right)$$

Computed via pure-Rust radix-2 Cooley-Tukey 1D FFT along all rows followed by all columns in $O(N^2 \log N)$.

**Azimuthal Radial PSD Profile**:

After shifting DC to $(N/2, N/2)$, let $P(u,v) = \ln\!\big(1 + |\hat{I}_{\text{shift}}(u,v)|^2\big)$ and define discrete concentric rings $\mathcal{R}_r = \{(u,v) : \lfloor\sqrt{(u - N/2)^2 + (v - N/2)^2}\rfloor = r\}$ for $r = 1, \dots, N/2 - 1$:

$$S(r) = \frac{1}{|\mathcal{R}_r|} \sum_{(u,v)\in \mathcal{R}_r} P(u,v)$$

**Spectral Forensics Features**:
1. **Power-Law Slope ($\beta$)**: Ordinary least-squares fit of $S(r) \approx a - \beta \ln(r)$ over mid-to-high radii. Natural photographs cluster near $\beta \approx 1.8\text{–}2.4$; over-smoothed AI renders produce steeper decay, while aliasing/upsampling grids flatten or invert the tail.
2. **High-Frequency Peak-to-Floor Anomaly ($\Delta_{\text{peak}}$)**:
   $$\Delta_{\text{peak}} = \max_{r \ge r_0} \Big(S(r) - \mathrm{median}_{|k-r|\le 2} S(k)\Big)$$
   Captures narrowband spectral spikes produced by neural upsampling layers (GAN/VAE/diffusion decoders).

---

### 2.5 Spatial Rich Model (SRM) 3×3 Noise Residual & Patch Variance Consistency

**Purpose**: Suppress semantic image content and expose camera sensor shot noise (PRNU / photon noise) versus synthetic generation or localized face-swap / inpainting inconsistencies.

**SRM 3×3 High-Pass Residual Kernels**:

$$K_{\text{edge3}} = \frac{1}{4}\begin{bmatrix} 0 & -1 & 0 \\ -1 & 4 & -1 \\ 0 & -1 & 0 \end{bmatrix}, \qquad K_{\text{square3}} = \frac{1}{12}\begin{bmatrix} -1 & 2 & -1 \\ 2 & -4 & 2 \\ -1 & 2 & -1 \end{bmatrix}$$

Convolving luminance $Y$ with $K$ yields the residual map $R = Y * K$, truncated to $[-T, T]$ to prevent sharp object edges from dominating noise statistics.

**Patch-Level Noise Variance Consistency**:

Partition $R$ into $M$ non-overlapping $P \times P$ patches (e.g., $P = 16$). For each patch $m \in \{1, \dots, M\}$, compute its residual variance:

$$\sigma_m^2 = \frac{1}{P^2}\sum_{(x,y)\in \mathcal{P}_m} \big(R(x,y) - \bar{R}_m\big)^2$$

Compute cross-patch noise statistics:

$$\mu_{\sigma^2} = \frac{1}{M}\sum_{m=1}^{M} \sigma_m^2, \qquad s_{\sigma^2} = \sqrt{\frac{1}{M}\sum_{m=1}^{M} (\sigma_m^2 - \mu_{\sigma^2})^2}, \qquad \mathrm{CV}_{\text{SRM}} = \frac{s_{\sigma^2}}{\mu_{\sigma^2} + \epsilon}$$

- **Physical Discrimination**:
  - **Globally Synthetic Images**: Lack physical sensor shot-noise variance floor ($\mu_{\sigma^2}$ collapses toward zero or behaves artificially uniformly across luminance regimes).
  - **Localized Inpainting / Deepfake Face-Swaps**: Create sharp variance disparity between authentic background patches and synthetic foreground patches, driving extreme $\mathrm{CV}_{\text{SRM}}$ and bimodal patch-variance distributions.

---

### 2.6 Ad-Link Guard & Stage-2 Interception (`verishield-media`)

When a user taps a link or sponsored ad card, `evaluate_ad_link(url, anchor_text, is_ad_container, image_flagged)` fuses:

1. **Upstream Visual Context**: Whether the accompanying media was flagged (`image_flagged == true`) and whether the element sits inside an ad/sponsored container (`is_ad_container == true`).
2. **URL Structural & Lexical Signals**:
   - Punycode / IDN homoglyph detection (`xn--`, mixed-script confusables)
   - Brand & institution lookalike edit-distance / token spoofing (e.g., HK retail banks, HKMA, GovHK, Post, Octopus, delivery/investment portals)
   - Raw IPv4/IPv6 hosts, suspicious free/abuse TLDs, URL shortener/redirect chains, excessive subdomain depth, `@` credential tricks
3. **Multilingual Lure Semantics**: High-risk financial urgency phrases in anchor/caption text (guaranteed investment returns, celebrity endorsement giveaways, account suspension, urgent HKID/OTP verification).
4. **Stage-2 Blocking Trigger**: Any flagged verdict (`RiskLevel::LikelyAi | VerifiedAi | HighRiskScam`) returns `should_block = true`, `action = InterventionAction::BlockLinkWithModal`, referencing canonical keys `modal_ai_warning_title` and `modal_ai_warning_body`.

---

## 3. Call Screening & Deepfake Voice Forensics (`verishield-voice`)

### 3.1 Offline Call Shield

`screen_call(caller, user_number, recent_burst_count, is_in_contacts)` executes purely on E.164/local caller metadata:
- **Trusted Contacts Allowlist**: Known contacts (`is_in_contacts == true`) bypass automated blocking unless explicitly overridden.
- **Neighbor-Spoofing Proximity**: Computes longest shared prefix length between normalized `caller` and `user_number` (excluding exact self-match), flagging classic robocall neighbor-spoofing.
- **HK `+852` & International Spoofing Patterns**: Detects anomalous overseas `+852` spoofing prefixes (e.g., `+852` formatted with non-standard carrier routing or unallocated prefixes), suspicious `00`/`+` double-prefix spoofing, and malformed/withheld caller IDs.
- **Burst Velocity**: Flags repeated rapid call bursts (`recent_burst_count >= 3`) characteristic of automated scam dialers.
- **Signed `.vsfeed` Local Blocklist**: Matches SHA-256 salted hashes / prefix tries loaded from offline Ed25519-verified enterprise threat feeds.

---

### 3.2 Linear Frequency Cepstral Coefficients (LFCC)

Unlike MFCC—which warps frequency onto the nonlinear Mel scale and severely compresses bandwidth above 4 kHz—**LFCC** distributes triangular filterbanks **linearly** across the full spectrum $[f_{\min}, f_s / 2]$. Neural vocoders (HiFi-GAN, WaveNet, EnCodec, Diffusion vocoders) frequently leave high-frequency phase-smearing and spectral-envelope artifacts between 3.5 kHz and 8 kHz that LFCC captures cleanly.

**Extraction Pipeline** on 16 kHz PCM audio $x[n]$:

1. **Pre-emphasis** ($\alpha = 0.97$):
   $$x'[n] = x[n] - \alpha\,x[n-1]$$
2. **Hamming-Windowed Framing** (frame length $L = 400$ samples = 25 ms, hop $H = 160$ samples = 10 ms):
   $$w[n] = 0.54 - 0.46\cos\!\left(\frac{2\pi n}{L - 1}\right), \qquad x_t[n] = x'[tH + n]\,w[n]$$
3. **Power Spectrum** via zero-padded radix-2 FFT ($N_{\text{FFT}} = 512$):
   $$P_t[k] = \frac{1}{N_{\text{FFT}}}\,|X_t[k]|^2, \qquad k = 0, \dots, \frac{N_{\text{FFT}}}{2}$$
4. **Linear Triangular Filterbank** ($M$ filters, e.g., $M = 20$, linearly spaced center frequencies $f_m = f_{\min} + m\frac{f_{\max}-f_{\min}}{M+1}$):
   $$H_m(f) = \begin{cases} \dfrac{f - f_{m-1}}{f_m - f_{m-1}} & f_{m-1} \le f \le f_m \\[6pt] \dfrac{f_{m+1} - f}{f_{m+1} - f_m} & f_m < f \le f_{m+1} \\[6pt] 0 & \text{otherwise} \end{cases}$$
   $$E_t[m] = \ln\!\left(\epsilon + \sum_{k=0}^{N_{\text{FFT}}/2} P_t[k]\,H_m(f_k)\right)$$
5. **Type-II DCT Cepstral Coefficients** ($q = 0, \dots, Q-1$):
   $$c_t[q] = \sum_{m=0}^{M-1} E_t[m]\cos\!\left(\frac{\pi q (m + 0.5)}{M}\right)$$
6. **Temporal Dynamics & High-Band Anomaly Score**:
   $$\Delta c_t[q] = \frac{c_{t+1}[q] - c_{t-1}[q]}{2}$$
   Evaluates high-order cepstral variance collapse, upper-band spectral flatness, and over-regularized frame-to-frame trajectories typical of cloned speech.

---

### 3.3 Fundamental Frequency ($F_0$), Jitter, and Shimmer

Biological vocal folds vibrate quasi-periodically with natural micro-variations in period (**jitter**) and peak amplitude (**shimmer**). Synthetic TTS and real-time voice-cloning models exhibit either unnaturally smooth pitch contours (sub-physiological jitter/shimmer) or erratic vocoder frame discontinuities.

1. **YIN / Normalized Autocorrelation Pitch Estimator** over voiced lags $\tau \in [\tau_{\min}, \tau_{\max}]$ (corresponding to $F_0 \in [70\text{ Hz}, 400\text{ Hz}]$):
   $$d_t(\tau) = \sum_{j=0}^{W-1} \big(x[t+j] - x[t+j+\tau]\big)^2$$
   $$d'_t(\tau) = \begin{cases} 1 & \tau = 0 \\[6pt] \dfrac{d_t(\tau)}{\frac{1}{\tau}\sum_{j=1}^{\tau} d_t(j)} & \tau > 0 \end{cases}$$
   The fundamental period $T_i = \tau_0 / f_s$ ($F_{0,i} = 1 / T_i$) is selected at the first local minimum below the voicing threshold with parabolic interpolation.
2. **Relative Pitch Jitter** across consecutive voiced cycles $\{T_i\}_{i=1}^{N}$:
   $$\mathrm{Jitter}_{\text{rel}} = \frac{\dfrac{1}{N - 1}\sum_{i=1}^{N-1} |T_{i+1} - T_i|}{\dfrac{1}{N}\sum_{i=1}^{N} T_i + \epsilon}$$
3. **Relative Amplitude Shimmer** across consecutive cycle peak-to-peak amplitudes $\{A_i\}_{i=1}^{N}$:
   $$\mathrm{Shimmer}_{\text{rel}} = \frac{\dfrac{1}{N - 1}\sum_{i=1}^{N-1} |A_{i+1} - A_i|}{\dfrac{1}{N}\sum_{i=1}^{N} A_i + \epsilon}$$

- **Physical Discrimination**: Natural human speech typically exhibits $\mathrm{Jitter}_{\text{rel}} \in [0.003, 0.018]$ and $\mathrm{Shimmer}_{\text{rel}} \in [0.015, 0.075]$. Over-smoothed neural voices collapse below physiological floors, while vocoder glitches produce extreme cycle-to-cycle outliers.

---

### 3.4 Harmonics-to-Noise Ratio (HNR)

HNR quantifies the energy ratio between periodic glottal harmonics and aperiodic aspiration/turbulence noise in voiced frames.

Given the normalized short-time autocorrelation at lag $\tau$:

$$r(\tau) = \frac{\sum_{j=0}^{W-1-\tau} x[j]\,x[j+\tau]}{\sqrt{\left(\sum_{j=0}^{W-1-\tau} x[j]^2\right)\left(\sum_{j=0}^{W-1-\tau} x[j+\tau]^2\right)} + \epsilon}$$

Let $r_{\max} = \max_{\tau \in [\tau_{\min}, \tau_{\max}]} r(\tau)$ at the pitch lag $\tau_0$:

$$\mathrm{HNR}_{\text{dB}} = 10\log_{10}\!\left(\frac{\mathrm{clamp}_{[0, 1-\epsilon]}(r_{\max})}{1 - \mathrm{clamp}_{[0, 1-\epsilon]}(r_{\max})}\right)$$

- **Physical Discrimination**: Human speakers produce natural glottal breathiness ($\mathrm{HNR} \approx 10\text{–}22\text{ dB}$ with rich variance across phonemes). Neural vocoders frequently produce hyper-clean harmonic periodicity ($>26\text{ dB}$) or synthetic buzziness with unnatural variance profiles.

---

### 3.5 Audio Splice & Cut-and-Paste Discontinuity Detection

Scammers often combine an authentic stolen greeting (*"Hi Mom, it's me!"*) with a cloned or pre-recorded emergency payment demand. Splice detection identifies acoustic environment breaks and phase/waveform discontinuities:

1. **Log-Spectral Flux**:
   $$\mathrm{SF}(t) = \sqrt{\frac{1}{K}\sum_{k=0}^{K-1} \Big(\ln(|X_t[k]| + \epsilon) - \ln(|X_{t-1}[k]| + \epsilon)\Big)^2}$$
2. **Background Noise-Floor Step Change**:
   Partition the utterance into sliding macro-windows (e.g., 250 ms) and estimate the ambient noise floor as the 10th percentile frame energy $N_{\text{floor}}(m) = \mathrm{P}_{10}(\{\mathcal{E}_t\}_{t\in \mathcal{W}_m})$:
   $$\Delta N_{\text{floor}}(m) = \big|10\log_{10}(N_{\text{floor}}(m) + \epsilon) - 10\log_{10}(N_{\text{floor}}(m-1) + \epsilon)\big|$$
3. **Waveform / Zero-Crossing Discontinuity**:
   Detects abrupt single-sample step jumps $|x[n] - x[n-1]| > \kappa\,\sigma_{\text{local}}$ paired with sudden room-tone spectral-centroid shifts.

High co-occurrence of noise-floor step jumps ($\Delta N_{\text{floor}}$) and localized spectral-flux outliers ($\mathrm{SF}(t)$ z-score $> 3.5$) flags audio splicing immediately.

---

## 4. Adaptive Tier-1 & Tier-2 Local Light LLM Semantic Engine (`verishield-llm`)

### 4.1 Tier-1 Fast Deterministic Semantic Analyzer (`DeviceTier::Standard`)

Always executes first in `<5 ms` on every device:
- Normalizes Unicode text (NFKC-like folding, Traditional/Simplified Chinese & Cantonese lexical normalization, case folding).
- Scores seven structured manipulation dimensions with domain-specific weights:
  1. **Authority Impersonation** (HK Police, Immigration, Customs, Court, Bank Fraud Dept, Government Subsidy)
  2. **Urgency & Coercion** (arrest warrant, account freeze within hours, immediate transfer)
  3. **Credential / OTP Harvesting** (6-digit SMS verification code, e-banking PIN, HKID/passport photo)
  4. **Financial Extraction** (FPS/bank transfer, crypto wallet, gift cards, remote-desktop app install)
  5. **Secrecy & Isolation** (*"do not tell your family"*, *"confidential investigation"*)
  6. **Grandparent / Family Emergency Lure** (hospital bail, kidnapped/arrested grandchild)
  7. **Investment / Pig-Butchering Lure** (guaranteed insider stock/crypto profit, VIP group)
- **Context & Negation Guardrails**: Down-weights benign reporting/educational contexts (e.g., news articles warning about scams, police anti-scam advisories, family discussions explaining how to spot scams) to preserve **≥99.0% Precision**.

### 4.2 Tier-2 Opt-In On-Device Quantized Light LLM (`DeviceTier::Enhanced`)

Activated **only** when `classify_device_tier` returns `DeviceTier::Enhanced` (`ram_mb >= 6144 && has_npu_or_fp16 && battery_percent >= 15 && !low_power_mode && user_opted_in_tier2`).

**Mathematical Formulation**:
- Tokenizes the transcript/caption into subword/character n-gram embeddings $\mathbf{E} \in \mathbb{R}^{L \times d}$ using int8/int4 quantized weight matrices $\mathbf{W}_q = s_W \cdot \mathrm{round}(\mathbf{W} / s_W)$ (symmetric per-channel quantization).
- Computes contextual pooled representation $\mathbf{h}_{\text{pool}} \in \mathbb{R}^{d}$ via compact attention-weighted pooling:
  $$\alpha_t = \frac{\exp(\mathbf{q}^\top \mathbf{h}_t / \sqrt{d})}{\sum_{j=1}^{L} \exp(\mathbf{q}^\top \mathbf{h}_j / \sqrt{d})}, \qquad \mathbf{h}_{\text{pool}} = \sum_{t=1}^{L} \alpha_t \mathbf{h}_t$$
- Outputs temperature-calibrated tactic probabilities $p_k$ and overall scam-intent confidence $C_{\text{sem}}$:
  $$p_k = \sigma\!\left(\frac{\mathbf{w}_k^\top \mathbf{h}_{\text{pool}} + b_k}{T_{\text{cal}}}\right), \qquad \sigma(z) = \frac{1}{1 + e^{-z}}$$
- **Deterministic Deadline & Fallback**: If execution approaches the strict latency budget (`<5,000 ms`, internal soft deadline well below budget), Tier-2 aborts cleanly and returns the Tier-1 verdict with `fell_back_to_tier1 = true`.

---

## 5. Offline Cryptographic Verification (`verishield-core` & `verishield-enterprise`)

All trust anchors are verified 100% offline with zero third-party crypto crates:

1. **SHA-256 & SHA-512 (FIPS 180-4)**: Pure-Rust and pure-Python implementations validated directly against official NIST test vectors.
2. **HMAC-SHA256 (RFC 2104)**:
   $$\mathrm{HMAC}(K, m) = \mathrm{SHA\text{-}256}\Big((K' \oplus \mathrm{opad}) \,\|\, \mathrm{SHA\text{-}256}((K' \oplus \mathrm{ipad}) \,\|\, m)\Big)$$
   Used for salted-hash telemetry and integrity MACs.
3. **Ed25519 Signature Verification (RFC 8032)**:
   Operates over the twisted Edwards curve $-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod{p}$ with $p = 2^{255} - 19$ and $d = -\frac{121665}{121666} \bmod p$. Given public key $A$, message $M$, and 64-byte signature $(R, S)$:
   $$k = \mathrm{SHA\text{-}512}(R \,\|\, A \,\|\, M) \bmod \ell, \qquad [8S]B \stackrel{?}{=} [8]R + [8k]A$$
   Verifies B2B2C Partner Pass QR certificates and `.vsfeed` Enterprise Threat Feeds completely offline with zero PKI/OCSP network lookups.

---

## 6. Rigorous Adversarial Verification & Parity Gate

Every commit is gated in CI by `verishield-cli benchmark --rigorous` and `pytest -v reference-python/tests/`:

| Detector | Adversarial Corpus Size | Minimum Accuracy | Minimum Precision | Minimum Recall | Worst-Case (`max`) Latency | Rust↔Python Parity |
|---|---|---|---|---|---|---|
| `media` (Image / Frame Forensics) | ≥300 hard-pos & hard-neg | **≥99.0%** | **≥99.0%** | **≥99.0%** | **<5,000 ms** | `\|rust - py\| <= 1e-3` |
| `ad_link` (Ad & URL Interception) | ≥300 hard-pos & hard-neg | **≥99.0%** | **≥99.0%** | **≥99.0%** | **<5,000 ms** | `\|rust - py\| <= 1e-3` |
| `voice_tier1` (LFCC/F0/HNR/Splice) | ≥300 hard-pos & hard-neg | **≥99.0%** | **≥99.0%** | **≥99.0%** | **<5,000 ms** | `\|rust - py\| <= 1e-3` |
| `semantic_tier2` (Tier-1/Tier-2 LLM) | ≥300 hard-pos & hard-neg | **≥99.0%** | **≥99.0%** | **≥99.0%** | **<5,000 ms** | `\|rust - py\| <= 1e-3` |
| **Combined Suite** | **1,200+ samples + fuzz corpus** | **≥99.0% each** | **≥99.0% each** | **≥99.0% each** | **<5,000 ms each** | **Zero network sockets** |

Hard-negative stress cases explicitly include heavily JPEG-recompressed authentic smartphone photos, authentic noisy telephony speech, legitimate bank security notices, and news reports discussing scams. Hard-positive stress cases explicitly include metadata-stripped synthetic images, spliced human+AI voice clips, punycode lookalike URLs, and multi-tactic Cantonese/English scam scripts.
