// VeriShield Safari Content Script — Two-Stage Automatic Offline AI & Scam Link Protection
// Zero external network requests, zero speech synthesis, strict Apple HIG visual overlays.
(() => {
  "use strict";

  const runtimeApi = typeof browser !== "undefined" ? browser.runtime : (typeof chrome !== "undefined" ? chrome.runtime : null);

  let localized = {
    language_code: "en",
    rtl: false,
    notif_ai_detected_title: "AI-Generated Content Detected",
    notif_ai_detected_body: "Be careful — content on your screen appears to be AI-generated.",
    modal_ai_warning_title: "AI-Generated Content Warning",
    modal_ai_warning_body: "This is AI-generated. This might be a scam.",
    modal_phishing_warning_title: "Scam Website Warning",
    modal_phishing_warning_body: "This is a scam website. It might steal your personal information or money.",
    modal_take_me_back: "Take Me Back",
    modal_acknowledge_continue: "Acknowledge & Continue"
  };

  const AI_SIGNAL_REGEX = /(midjourney|dall-e|stable[\s-]?diffusion|sdxl|firefly|c2pa|ai[\s-]?generated|deepfake|sora|comfyui|flux\.1|synthetic)/i;
  const AD_SELECTOR = "[data-ad], [data-ad-slot], [aria-label*='Sponsored' i], [aria-label*='Ad' i], ins.adsbygoogle, .sponsored, .ad-banner, .promoted-post";
  const SCAM_LURE_REGEX = /(guaranteed profit|ai trading bot|double your money|celebrity giveaway|claim urgent reward|verify bank account|穩賺不賠|保證回報|限時領取|點擊驗證帳戶)/i;
  const PHISHING_URL_REGEX = /(\.(xyz|top|vip|click|buzz|gq|tk|cc|shop|invalid)(\/|$)|xn--|hsbc-hk|hangseng-ebank|bochk-reward|hkma-anti-fraud|immd-hk|hkpost-parcel|sf-express-hk|octopus-subsidy|mpf-early-claim|verify-login|verify-account|account-suspended)/i;
  const PHISHING_TEXT_REGEX = /(verify bank account|account suspended|parcel redelivery|enter your otp|update payment method|點擊驗證帳戶|帳戶已被凍結|包裹派送失敗|輸入驗證碼|免費領取補貼)/i;

  const inspectedElements = new WeakSet();
  const flaggedContainers = new WeakSet();
  let stage1Shown = false;
  let stage2ModalOpen = false;
  let bypassTargetHref = null;

  function sendNative(payload) {
    return new Promise((resolve) => {
      if (!runtimeApi || typeof runtimeApi.sendMessage !== "function") {
        resolve(null);
        return;
      }
      try {
        runtimeApi.sendMessage(payload, (response) => {
          if (response && response.localized) {
            localized = Object.assign({}, localized, response.localized);
          }
          resolve(response || null);
        });
      } catch (_err) {
        resolve(null);
      }
    });
  }

  function applyDirection(el) {
    el.setAttribute("dir", localized.rtl ? "rtl" : "ltr");
    if (localized.language_code) {
      el.setAttribute("lang", localized.language_code);
    }
  }

  // Stage 1: Calm Apple HIG top notification banner when AI-generated content appears.
  function showStage1Banner(reason) {
    if (stage1Shown || !document.body) {
      return;
    }
    stage1Shown = true;

    const existing = document.getElementById("verishield-stage1-banner");
    if (existing) {
      return;
    }

    const banner = document.createElement("aside");
    banner.id = "verishield-stage1-banner";
    banner.className = "vs-stage1-banner";
    banner.setAttribute("role", "status");
    banner.setAttribute("aria-live", "polite");
    applyDirection(banner);

    const icon = document.createElement("span");
    icon.className = "vs-stage1-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = "!";

    const textWrap = document.createElement("div");
    textWrap.className = "vs-stage1-copy";

    const title = document.createElement("strong");
    title.className = "vs-stage1-title";
    title.textContent = localized.notif_ai_detected_title;

    const body = document.createElement("p");
    body.className = "vs-stage1-body";
    body.textContent = reason || localized.notif_ai_detected_body;

    textWrap.appendChild(title);
    textWrap.appendChild(body);

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "vs-stage1-dismiss";
    closeBtn.setAttribute("aria-label", "Dismiss");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", () => banner.remove());

    banner.appendChild(icon);
    banner.appendChild(textWrap);
    banner.appendChild(closeBtn);
    document.body.appendChild(banner);
  }

  // Stage 2: High-contrast full-screen Apple HIG blocking modal intercepting clicks on flagged AI ads or phishing websites.
  function showStage2Modal(targetHref, reason, isPhishing) {
    if (stage2ModalOpen || !document.body) {
      return;
    }
    stage2ModalOpen = true;

    const backdrop = document.createElement("div");
    backdrop.id = "verishield-stage2-modal";
    backdrop.className = "vs-stage2-backdrop";
    backdrop.setAttribute("role", "alertdialog");
    backdrop.setAttribute("aria-modal", "true");
    applyDirection(backdrop);

    const dialog = document.createElement("div");
    dialog.className = "vs-stage2-card";

    const badge = document.createElement("div");
    badge.className = "vs-stage2-badge";
    badge.setAttribute("aria-hidden", "true");
    badge.textContent = "!";

    const heading = document.createElement("h2");
    heading.className = "vs-stage2-title";
    heading.textContent = isPhishing
      ? localized.modal_phishing_warning_title
      : localized.modal_ai_warning_title;

    const warning = document.createElement("p");
    warning.className = "vs-stage2-body";
    warning.textContent = isPhishing
      ? localized.modal_phishing_warning_body
      : localized.modal_ai_warning_body;

    const detail = document.createElement("p");
    detail.className = "vs-stage2-detail";
    detail.textContent = reason || targetHref;

    // Oversized Safe Default Primary Action ("Take Me Back")
    const backBtn = document.createElement("button");
    backBtn.type = "button";
    backBtn.className = "vs-btn-primary";
    backBtn.textContent = localized.modal_take_me_back;
    backBtn.addEventListener("click", () => {
      stage2ModalOpen = false;
      backdrop.remove();
    });

    // Explicit Secondary Action ("Acknowledge & Continue")
    const continueBtn = document.createElement("button");
    continueBtn.type = "button";
    continueBtn.className = "vs-btn-secondary";
    continueBtn.textContent = localized.modal_acknowledge_continue;
    continueBtn.addEventListener("click", () => {
      stage2ModalOpen = false;
      backdrop.remove();
      if (targetHref) {
        bypassTargetHref = targetHref;
        window.location.assign(targetHref);
      }
    });

    dialog.appendChild(badge);
    dialog.appendChild(heading);
    dialog.appendChild(warning);
    dialog.appendChild(detail);
    dialog.appendChild(backBtn);
    dialog.appendChild(continueBtn);
    backdrop.appendChild(dialog);
    document.body.appendChild(backdrop);
    backBtn.focus();
  }

  function markElementFlagged(el, reason) {
    el.setAttribute("data-verishield-ai-flagged", "true");
    const container = el.closest(AD_SELECTOR) || el.closest("a") || el.parentElement;
    if (container) {
      container.setAttribute("data-verishield-ai-flagged", "true");
      flaggedContainers.add(container);
    }
    showStage1Banner(reason);
  }

  async function inspectMediaNode(el) {
    if (!el || inspectedElements.has(el)) {
      return;
    }
    inspectedElements.add(el);

    const alt = (el.getAttribute("alt") || "").trim();
    const src = (el.getAttribute("src") || el.getAttribute("poster") || "").trim();
    const aria = (el.getAttribute("aria-label") || "").trim();
    const metaBlob = `${alt} ${src} ${aria}`;

    if (AI_SIGNAL_REGEX.test(metaBlob)) {
      const nativeRes = await sendNative({
        type: "analyzeImage",
        altText: metaBlob,
        pageUrl: window.location.href
      });
      const reason = nativeRes && nativeRes.plain_reason ? nativeRes.plain_reason : localized.notif_ai_detected_body;
      markElementFlagged(el, reason);
    }
  }

  function scanDocument() {
    const mediaNodes = document.querySelectorAll("img, video, picture");
    mediaNodes.forEach((node) => {
      inspectMediaNode(node);
    });

    const adContainers = document.querySelectorAll(AD_SELECTOR);
    adContainers.forEach((ad) => {
      if (inspectedElements.has(ad)) {
        return;
      }
      inspectedElements.add(ad);
      const text = (ad.innerText || "").slice(0, 400);
      if (AI_SIGNAL_REGEX.test(text) || SCAM_LURE_REGEX.test(text)) {
        markElementFlagged(ad, localized.notif_ai_detected_body);
      }
    });
  }

  // Capture-phase click interceptor blocking flagged AI ads & suspicious links BEFORE navigation.
  document.addEventListener(
    "click",
    (event) => {
      if (stage2ModalOpen) {
        return;
      }
      const target = event.target instanceof Element ? event.target : null;
      if (!target || target.closest("#verishield-stage2-modal") || target.closest("#verishield-stage1-banner")) {
        return;
      }

      const anchor = target.closest("a[href]");
      if (!anchor) {
        return;
      }

      const href = anchor.href || "";
      if (!href || href === bypassTargetHref) {
        bypassTargetHref = null;
        return;
      }

      const adContainer = anchor.closest(AD_SELECTOR);
      const flaggedParent = anchor.closest("[data-verishield-ai-flagged='true']");
      const imageFlagged = Boolean(flaggedParent || flaggedContainers.has(anchor) || (adContainer && flaggedContainers.has(adContainer)));
      const anchorText = ((adContainer ? adContainer.innerText : anchor.innerText) || "").slice(0, 300);
      const looksPhishing = PHISHING_URL_REGEX.test(href) || PHISHING_TEXT_REGEX.test(anchorText);
      const looksSuspicious = imageFlagged || looksPhishing || SCAM_LURE_REGEX.test(anchorText);

      if (!looksSuspicious) {
        return;
      }

      // Immediately halt navigation so user cannot be redirected before offline verdict finishes.
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();

      sendNative({
        type: "evaluateAdLink",
        url: href,
        text: anchorText,
        isAdContainer: Boolean(adContainer),
        imageFlagged
      }).then((decision) => {
        const shouldBlock = decision ? Boolean(decision.should_block) : looksSuspicious;
        if (shouldBlock) {
          const isPhishing = decision
            ? (decision.action === "block_phishing_with_modal" || decision.modal_title_key === "modal_phishing_warning_title")
            : (looksPhishing && !imageFlagged);
          showStage2Modal(href, decision && decision.plain_reason ? decision.plain_reason : "", isPhishing);
        } else {
          bypassTargetHref = href;
          window.location.assign(href);
        }
      });
    },
    true
  );

  // Initialize localized strings from native App Group store & observe dynamic SPA content.
  sendNative({ type: "getLocalizedStrings" }).then(() => {
    scanDocument();
  });

  if (document.documentElement) {
    const observer = new MutationObserver(() => {
      scanDocument();
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }
})();
