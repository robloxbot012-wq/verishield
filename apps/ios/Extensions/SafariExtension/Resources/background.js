// VeriShield Safari Web Extension Background Service Worker (100% offline native bridge)
const NATIVE_APP_ID = "com.verishield.ios";

const FALLBACK_LOCALIZED = {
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

async function sendToNative(payload) {
  try {
    const runtime = typeof browser !== "undefined" ? browser.runtime : chrome.runtime;
    if (runtime && typeof runtime.sendNativeMessage === "function") {
      const response = await runtime.sendNativeMessage(NATIVE_APP_ID, payload);
      if (response && typeof response === "object") {
        return response;
      }
    }
  } catch (_err) {
    // Graceful offline fallback when native host is temporarily unavailable.
  }
  return { ok: true, localized: FALLBACK_LOCALIZED };
}

const runtimeApi = typeof browser !== "undefined" ? browser.runtime : chrome.runtime;

if (runtimeApi && runtimeApi.onMessage) {
  runtimeApi.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || typeof message !== "object") {
      return false;
    }
    sendToNative(message)
      .then((res) => sendResponse(res))
      .catch(() => sendResponse({ ok: false, localized: FALLBACK_LOCALIZED }));
    return true;
  });
}
