(() => {
  if (window.__SAF_SENSOR_INSTALLED__) return;
  window.__SAF_SENSOR_INSTALLED__ = true;

  const KEYWORDS = [
    "password", "pass", "pwd", "passwd",
    "login", "signin", "auth", "credential",
    "user", "email", "account", "search",
    "query", "card", "cvv", "postal"
  ];

  const observedRoots = new WeakSet();
  const trackedInputs = new WeakSet();
  const hookedContainers = new WeakSet();
  const uidToElement = new Map();
  const pendingRoots = new Set();
  let scanScheduled = false;
  let uidCounter = 1;

  const origAttachShadow = Element.prototype.attachShadow;
  Element.prototype.attachShadow = function (init) {
    const shadowRoot = origAttachShadow.call(this, init);
    observeRoot(shadowRoot);
    scanInputsInRoot(shadowRoot);
    return shadowRoot;
  };

  function getDomDepth(el) {
    let depth = 0;
    let curr = el;
    while (curr) {
      depth++;
      if (curr.parentElement) {
        curr = curr.parentElement;
      } else if (curr.getRootNode && curr.getRootNode() instanceof ShadowRoot) {
        curr = curr.getRootNode().host;
      } else {
        break;
      }
    }
    return Math.min(depth / 20.0, 1.0);
  }

  function findFormOrRoot(el) {
    let curr = el;
    while (curr) {
      if (curr.tagName === "FORM") return curr;
      if (curr.parentElement) {
        curr = curr.parentElement;
      } else if (curr.getRootNode && curr.getRootNode() instanceof ShadowRoot) {
        curr = curr.getRootNode().host;
      } else {
        break;
      }
    }
    return el.getRootNode ? el.getRootNode() : document;
  }

  function findUsernameInput(container, pwdEl) {
    if (!container || !container.querySelectorAll) return null;
    const candidates = Array.from(container.querySelectorAll("input"));
    return candidates.find((inp) => {
      if (inp === pwdEl || inp.disabled || inp.readOnly) return false;
      const t = (inp.type || "text").toLowerCase();
      return !["hidden", "submit", "button", "checkbox", "radio", "file", "password", "reset", "image"].includes(t);
    }) || null;
  }

  function getContextText(input) {
    const parts = [
      input.id || "",
      input.name || "",
      input.getAttribute("placeholder") || "",
      input.getAttribute("aria-label") || "",
      input.getAttribute("data-label") || "",
      input.getAttribute("autocomplete") || ""
    ];

    const root = input.getRootNode ? input.getRootNode() : document;
    if (input.id && root.querySelector) {
      const explicitLabel = root.querySelector(`label[for="${CSS.escape(input.id)}"]`);
      if (explicitLabel) parts.push(explicitLabel.textContent || "");
    }

    const parentLabel = input.closest("label");
    if (parentLabel) parts.push(parentLabel.textContent || "");

    const prev = input.previousElementSibling;
    if (prev) parts.push((prev.textContent || "").slice(0, 50));

    if (input.parentElement) {
      parts.push((input.parentElement.textContent || "").slice(0, 50));
    }

    return parts
      .join(" ")
      .toLowerCase()
      .replace(/密碼|密码|口令|パスワード|비밀번호/g, " password ")
      .replace(/帳號|账号|用戶名|用户名|使用者|ユーザー|아이디/g, " user account ");
  }

  function extractFeatures(input) {
    const inputType = (input.getAttribute("type") || "text").toLowerCase().trim();
    const autocomplete = (input.getAttribute("autocomplete") || "").toLowerCase();
    const style = window.getComputedStyle(input);

    const textSecurity = (
      style.webkitTextSecurity ||
      style.getPropertyValue("-webkit-text-security") ||
      "none"
    ).toLowerCase().trim();
    const hasCssPasswordMask = textSecurity !== "" && textSecurity !== "none";

    const isTypePassword = (inputType === "password" || hasCssPasswordMask) ? 1.0 : 0.0;
    const isTypeEmail = inputType === "email" ? 1.0 : 0.0;
    const isTypeText = (inputType === "text" || inputType === "" || hasCssPasswordMask) ? 1.0 : 0.0;
    const isTypeHidden = (inputType === "hidden" || input.hasAttribute("hidden") || style.display === "none") ? 1.0 : 0.0;
    const isReadonly = (input.readOnly || input.hasAttribute("readonly")) ? 1.0 : 0.0;
    const isDisabled = (input.disabled || input.hasAttribute("disabled")) ? 1.0 : 0.0;
    const hasAcPwd = autocomplete.includes("password") ? 1.0 : 0.0;

    const attrFeats = [
      isTypePassword, isTypeEmail, isTypeText,
      isTypeHidden, isReadonly, isDisabled, hasAcPwd
    ];

    const domDepth = getDomDepth(input);
    const container = findFormOrRoot(input);
    const hasFormParent = container.tagName === "FORM" ? 1.0 : 0.0;

    const prevEl = input.previousElementSibling;
    const prevSiblingLabel = (prevEl && (prevEl.tagName === "LABEL" || prevEl.tagName === "SPAN")) ? 1.0 : 0.0;

    const rect = input.getBoundingClientRect();
    const aspectRatio = (rect.width > 0 && rect.height > 0)
      ? Math.min(Math.max(rect.width / rect.height, 0.5), 12.0) / 10.0
      : 0.58;

    const inputCountRaw = container.querySelectorAll ? container.querySelectorAll("input:not([type='hidden'])").length : 2;
    const inputCount = Math.min(Math.max(inputCountRaw, 1), 10) / 10.0;

    const structFeats = [domDepth, hasFormParent, prevSiblingLabel, aspectRatio, inputCount];

    const contextText = getContextText(input);
    const kwFeats = KEYWORDS.map(kw => (contextText.includes(kw) ? 1.0 : 0.0));

    return [...attrFeats, ...structFeats, ...kwFeats];
  }

  function processInput(input) {
    if (!input || !input.isConnected || trackedInputs.has(input)) return;
    const inputType = (input.getAttribute("type") || "text").toLowerCase();
    if (["hidden", "submit", "button", "checkbox", "radio", "file", "reset", "image"].includes(inputType)) return;

    trackedInputs.add(input);
    const uid = `saf_${uidCounter++}`;
    uidToElement.set(uid, input);

    // 立即為所屬表單掛載送出捕獲，避免使用者快速按 Enter 時 Wasm 尚未回傳
    attachSubmissionCapture(input);

    const features = extractFeatures(input);
    window.postMessage({
      source: "SAF_MAIN_SENSOR",
      type: "CLASSIFY_INPUT",
      uid,
      features
    }, "*");
  }

  function scanInputsInRoot(root) {
    if (!root || !root.querySelectorAll) return;
    root.querySelectorAll("input").forEach(processInput);
  }

  function scheduleScan(root) {
    if (!root) return;
    pendingRoots.add(root);
    if (!scanScheduled) {
      scanScheduled = true;
      requestAnimationFrame(() => {
        scanScheduled = false;
        const roots = Array.from(pendingRoots);
        pendingRoots.clear();
        for (const r of roots) {
          scanInputsInRoot(r);
        }
      });
    }
  }

  function observeRoot(targetRoot) {
    if (!targetRoot || observedRoots.has(targetRoot)) return;
    observedRoots.add(targetRoot);

    const observer = new MutationObserver((mutations) => {
      let hasAddedElement = false;
      for (const m of mutations) {
        for (const node of m.addedNodes) {
          if (node.nodeType !== Node.ELEMENT_NODE) continue;
          hasAddedElement = true;
          if (node.shadowRoot) {
            observeRoot(node.shadowRoot);
            scheduleScan(node.shadowRoot);
          }
        }
      }
      if (hasAddedElement) {
        scheduleScan(targetRoot);
      }
    });
    observer.observe(targetRoot, { childList: true, subtree: true });
  }

  function findPasswordInput(container) {
    if (!container || !container.querySelectorAll) return null;
    const inputs = Array.from(container.querySelectorAll("input"));
    return inputs.find((inp) => {
      if (inp.disabled || inp.readOnly) return false;
      const t = (inp.type || "text").toLowerCase();
      if (t === "password") return true;
      const style = window.getComputedStyle(inp);
      const ts = (style.webkitTextSecurity || style.getPropertyValue("-webkit-text-security") || "none").toLowerCase().trim();
      return ts !== "" && ts !== "none";
    }) || null;
  }

  function attachSubmissionCapture(anyInput) {
    const container = findFormOrRoot(anyInput);
    if (!container || hookedContainers.has(container)) return;
    hookedContainers.add(container);

    let lastSentSignature = "";
    const emitSubmitCredentials = () => {
      const pwdEl = findPasswordInput(container);
      if (!pwdEl) return;
      const password = pwdEl.value || "";
      if (!password) return;
      const userEl = findUsernameInput(container, pwdEl);
      const username = userEl ? (userEl.value || "").trim() : "";
      const sig = `${username}\x00${password}`;
      if (sig === lastSentSignature) return;
      lastSentSignature = sig;

      console.log("[Zero-Knowledge Sensor] 捕獲表單送出，傳送憑證至背景守護進程:", username);
      window.postMessage({
        source: "SAF_MAIN_SENSOR",
        type: "SUBMIT_CREDENTIALS",
        username,
        password
      }, "*");
    };

    container.addEventListener("submit", emitSubmitCredentials, true);
    container.addEventListener("keydown", (e) => {
      if (e.key === "Enter") emitSubmitCredentials();
    }, true);
    container.addEventListener("click", (e) => {
      const btn = e.target && e.target.closest ? e.target.closest("button, input[type='submit'], input[type='button']") : null;
      if (btn) emitSubmitCredentials();
    }, true);
  }

  function setNativeValue(el, value) {
    const desc = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
    if (desc && desc.set) {
      desc.set.call(el, value);
    } else {
      el.value = value;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || event.data.source !== "SAF_ISOLATED_WASM") return;

    if (event.data.type === "INFERENCE_RESULT") {
      const { uid, prob, latencyMs } = event.data;
      const el = uidToElement.get(uid);
      if (!el || !el.isConnected) return;

      console.log(`[Edge-AI] 節點 ${uid} | 密碼機率: ${(prob * 100).toFixed(2)}% | 推論耗時: ${latencyMs.toFixed(2)} ms`);
      if (prob >= 0.85) {
        el.style.outline = "2px solid #10b981";
        el.style.boxShadow = "0 0 8px rgba(16, 185, 129, 0.45)";
        el.title = `Edge-AI 辨識為密碼欄位 (信心度: ${(prob * 100).toFixed(1)}%)`;
        attachSubmissionCapture(el);
      }
    }

    // 讓 ISOLATED world 取得欄位元素以定位帳號選單：在目標欄位上派發事件，由 composedPath()[0] 取回元素
    if (event.data.type === "REQUEST_ANCHOR") {
      const el = uidToElement.get(event.data.uid);
      if (el && el.isConnected) {
        // 欄位位於 closed shadow root 時，事件會被重定向到宿主元素；
        // 暫時標記 data 屬性讓 ISOLATED world 透過 chrome.dom.openOrClosedShadowRoot 深入查找
        el.setAttribute("data-saf-anchor", event.data.uid);
        el.dispatchEvent(new CustomEvent("saf-anchor", { detail: event.data.uid, bubbles: true, composed: true }));
        el.removeAttribute("data-saf-anchor");
      }
    }

    if (event.data.type === "FILL_CREDENTIALS") {
      const { targetUid, credential } = event.data;
      const pwdEl = uidToElement.get(targetUid);
      if (!pwdEl || !pwdEl.isConnected) return;

      setNativeValue(pwdEl, credential.password);

      const container = findFormOrRoot(pwdEl);
      const userEl = findUsernameInput(container, pwdEl);
      if (userEl) {
        setNativeValue(userEl, credential.username);
        userEl.style.outline = "2px solid #3b82f6";
      }
      console.log(`[Zero-Knowledge Autofill] 已完成節點 ${targetUid} 端到端解密並自動填入憑證`);
    }
  });

  if (document.documentElement) {
    observeRoot(document.documentElement);
    scanInputsInRoot(document.documentElement);
  } else {
    window.addEventListener("DOMContentLoaded", () => {
      observeRoot(document.documentElement);
      scanInputsInRoot(document.documentElement);
    }, { once: true });
  }
})();