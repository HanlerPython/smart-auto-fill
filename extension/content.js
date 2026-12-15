(() => {
  console.info("[Zero-Knowledge] content.js 已載入（多帳號選單版）");
  let sessionPromise = null;
  let inferenceQueue = Promise.resolve();
  const originCredentialCache = new Map();
  const inFlightRequests = new Map();

  function getOriginKey() {
    if (window.location.protocol === "file:") {
      // 去除 ?query 與 #hash，避免頁面改變 hash（如 pushState）後快取鍵不一致
      return window.location.href.split(/[?#]/)[0];
    }
    return window.location.origin;
  }

  async function getSession() {
    if (!sessionPromise) {
      sessionPromise = (async () => {
        ort.env.wasm.wasmPaths = chrome.runtime.getURL("lib/");
        ort.env.wasm.numThreads = 1;
        const modelUrl = chrome.runtime.getURL("models/password_classifier_int8.onnx");
        return await ort.InferenceSession.create(modelUrl, {
          executionProviders: ["wasm"]
        });
      })();
    }
    return sessionPromise;
  }

  function enqueueInference(features) {
    const task = inferenceQueue.then(async () => {
      const session = await getSession();
      const inputTensor = new ort.Tensor("float32", Float32Array.from(features), [1, 28]);
      const t0 = performance.now();
      const results = await session.run({ input: inputTensor });
      const latencyMs = performance.now() - t0;
      const prob = results.prob.data[0];
      return { prob, latencyMs };
    });
    inferenceQueue = task.catch(() => {});
    return task;
  }

  // 回傳該網域所有帳號陣列（最近更新者在前）；無資料時回傳空陣列
  function fetchCredentialsForOrigin(originKey) {
    if (originCredentialCache.has(originKey)) {
      return Promise.resolve(originCredentialCache.get(originKey));
    }
    if (inFlightRequests.has(originKey)) {
      return inFlightRequests.get(originKey);
    }

    const reqPromise = new Promise((resolve) => {
      chrome.runtime.sendMessage({ type: "REQUEST_AUTOFILL", origin: originKey }, (res) => {
        inFlightRequests.delete(originKey);

        if (chrome.runtime.lastError) {
          console.warn("[Zero-Knowledge IPC] 通訊通道異常:", chrome.runtime.lastError.message);
          resolve([]);
          return;
        }

        if (res && res.status === "ok" && (res.credentials || res.credential)) {
          // 相容舊版 Native Host：僅回傳單筆 credential
          const list = Array.isArray(res.credentials) ? res.credentials : [res.credential];
          originCredentialCache.set(originKey, list);
          resolve(list);
        } else if (res && (res.status === "not_found" || res.status === "cancelled" || res.status === "locked")) {
          console.info(`[Zero-Knowledge IPC] 略過自動填入 (${res.status})`);
          resolve([]);
        } else {
          console.warn("[Zero-Knowledge IPC] 未填寫:", res);
          resolve([]);
        }
      });
    });

    inFlightRequests.set(originKey, reqPromise);
    return reqPromise;
  }

  // 表單送出後就地更新快取（同帳號覆蓋並移到最前），讓已掛載的選單立即反映新帳號
  // 與後端 upsert_web_credential 規則一致：無帳號名時，單一帳號則更新該筆，多帳號則不新增空白帳號
  function upsertCachedCredential(originKey, username, password) {
    const list = originCredentialCache.get(originKey);
    if (!list) {
      originCredentialCache.set(originKey, [{ username, password }]);
      return;
    }
    if (!username) {
      if (list.length === 1) list[0].password = password;
      return;
    }
    const idx = list.findIndex((c) => c.username === username);
    if (idx >= 0) list.splice(idx, 1);
    list.unshift({ username, password });
  }

  // 本頁最近一次填入的帳號名：表單只有密碼欄（兩段式登入）時，送出時用它辨識是哪一組帳號
  let lastFilledUsername = "";

  function resolveSubmitUsername(username) {
    return username || lastFilledUsername || "";
  }

  function postFill(uid, credential) {
    lastFilledUsername = credential.username || "";
    window.postMessage({
      source: "SAF_ISOLATED_WASM",
      type: "FILL_CREDENTIALS",
      targetUid: uid,
      credential
    }, "*");
  }

  // 向 MAIN world 索取 uid 對應的欄位元素（DOM 為兩個 world 共用）
  const pendingAnchors = new Map();

  function getShadowRoot(el) {
    if (chrome.dom && chrome.dom.openOrClosedShadowRoot) {
      try {
        return chrome.dom.openOrClosedShadowRoot(el);
      } catch {
        return el.shadowRoot;
      }
    }
    return el.shadowRoot;
  }

  // 從重定向後的節點出發，逐層深入（含 closed）shadow root 尋找帶有標記的目標欄位
  function findTaggedInput(start, uid, depth = 0) {
    if (!start || start.nodeType !== Node.ELEMENT_NODE || depth > 16) return null;
    if (start.tagName === "INPUT" && start.getAttribute("data-saf-anchor") === uid) return start;
    const root = getShadowRoot(start);
    if (!root) return null;
    const direct = root.querySelector(`input[data-saf-anchor="${CSS.escape(uid)}"]`);
    if (direct) return direct;
    // 目標可能位於更深層的巢狀 shadow host 內
    for (const child of root.querySelectorAll("*")) {
      if (getShadowRoot(child)) {
        const found = findTaggedInput(child, uid, depth + 1);
        if (found) return found;
      }
    }
    return null;
  }

  // 不依賴 e.detail（跨 world 的 CustomEvent.detail 可能讀不到），改以 data 屬性比對所有等待中的 uid
  window.addEventListener("saf-anchor", (e) => {
    const start = e.composedPath()[0];
    for (const [uid, resolve] of pendingAnchors) {
      const el = findTaggedInput(start, uid);
      if (el) {
        pendingAnchors.delete(uid);
        resolve(el);
        return;
      }
    }
  }, true);

  // 取得元素在 document 層級的最外層宿主（用於判斷點擊是否落在欄位所在的 shadow 區塊內）
  function getTopLevelHost(el) {
    let node = el;
    while (node && node.getRootNode) {
      const root = node.getRootNode();
      if (root instanceof ShadowRoot) {
        node = root.host;
      } else {
        break;
      }
    }
    return node;
  }

  function resolveAnchor(uid) {
    return new Promise((resolve) => {
      pendingAnchors.set(uid, resolve);
      window.postMessage({ source: "SAF_ISOLATED_WASM", type: "REQUEST_ANCHOR", uid }, "*");
      setTimeout(() => {
        if (pendingAnchors.get(uid) === resolve) {
          pendingAnchors.delete(uid);
          resolve(null);
        }
      }, 1000);
    });
  }

  function findSiblingUsernameInput(pwdEl) {
    const scope = pwdEl.form || (pwdEl.getRootNode ? pwdEl.getRootNode() : document);
    if (!scope || !scope.querySelectorAll) return null;
    return Array.from(scope.querySelectorAll("input")).find((inp) => {
      if (inp === pwdEl || inp.disabled || inp.readOnly) return false;
      const t = (inp.type || "text").toLowerCase();
      return ["text", "email", "tel", ""].includes(t);
    }) || null;
  }

  // 多帳號選單：在 ISOLATED world 以 closed shadow root 繪製，頁面腳本無法讀取帳號清單；
  // 僅使用者實際點選（isTrusted）的那一筆密碼才會送進頁面填入
  const accountPicker = (() => {
    let host = null;
    let listEl = null;
    let titleEl = null;
    let anchorEl = null;
    let current = null; // { uid, creds }
    let activeIdx = 0;
    const attached = new WeakSet();

    const STYLE = `
      :host { all: initial; }
      .panel {
        position: relative; min-width: 240px; max-width: 360px;
        background: #1f2428; color: #e6e6e6; border: 1px solid #2dd4bf55; border-radius: 10px;
        box-shadow: 0 8px 24px rgba(0,0,0,.45); font: 13px/1.4 system-ui, "Microsoft JhengHei", sans-serif;
        overflow: hidden;
      }
      .head { display: flex; align-items: center; justify-content: space-between;
        padding: 8px 10px; font-size: 12px; color: #5eead4; border-bottom: 1px solid #ffffff14; }
      .close { cursor: pointer; color: #9ca3af; padding: 0 4px; font-size: 14px; }
      .close:hover { color: #fff; }
      ul { list-style: none; margin: 0; padding: 4px 0; max-height: 260px; overflow-y: auto; }
      li { padding: 7px 12px; cursor: pointer; display: flex; flex-direction: column; }
      li.active { background: #14b8a633; }
      .user { font-weight: 600; word-break: break-all; }
      .user.empty { color: #9ca3af; font-weight: 400; font-style: italic; }
      .mask { font-size: 11px; color: #9ca3af; letter-spacing: 2px; }
    `;

    function ensureHost() {
      if (host && host.isConnected) return;
      host = document.createElement("saf-account-picker");
      const shadow = host.attachShadow({ mode: "closed" });
      shadow.innerHTML = `<style>${STYLE}</style>
        <div class="panel" role="listbox">
          <div class="head"><span class="title"></span><span class="close" title="關閉">✕</span></div>
          <ul></ul>
        </div>`;
      listEl = shadow.querySelector("ul");
      titleEl = shadow.querySelector(".title");
      shadow.querySelector(".close").addEventListener("mousedown", (e) => {
        e.preventDefault();
        if (e.isTrusted) close();
      });
      host.style.display = "none";
      (document.documentElement || document.body).appendChild(host);
    }

    function render() {
      titleEl.textContent = `選擇要填入的帳號（${current.creds.length}）`;
      listEl.textContent = "";
      current.creds.forEach((cred, i) => {
        const li = document.createElement("li");
        if (i === activeIdx) li.className = "active";
        const user = document.createElement("span");
        user.className = cred.username ? "user" : "user empty";
        user.textContent = cred.username || "（未填帳號名稱）";
        const mask = document.createElement("span");
        mask.className = "mask";
        mask.textContent = "••••••••";
        li.append(user, mask);
        // 使用 mousedown 並阻止預設行為，避免輸入框失焦
        li.addEventListener("mousedown", (e) => {
          e.preventDefault();
          if (e.isTrusted) pick(i);
        });
        li.addEventListener("mouseenter", () => setActive(i));
        listEl.appendChild(li);
      });
    }

    function setActive(i) {
      activeIdx = i;
      Array.from(listEl.children).forEach((li, idx) => {
        li.className = idx === i ? "active" : "";
        if (idx === i) li.scrollIntoView({ block: "nearest" });
      });
    }

    function position() {
      if (!isOpen()) return;
      if (!anchorEl.isConnected) {
        close();
        return;
      }
      const r = anchorEl.getBoundingClientRect();
      host.style.position = "fixed";
      host.style.top = `${Math.round(r.bottom + 4)}px`;
      host.style.left = `${Math.round(r.left)}px`;
      host.style.zIndex = "2147483647";
    }

    function isOpen() {
      return !!(host && host.style.display !== "none" && anchorEl);
    }

    function open(el, uid, creds) {
      if (!creds.length) return;
      ensureHost();
      anchorEl = el;
      current = { uid, creds };
      activeIdx = 0;
      render();
      host.style.display = "block";
      position();
    }

    function close() {
      if (host) host.style.display = "none";
      anchorEl = null;
      current = null;
    }

    function pick(i) {
      if (!current) return;
      const cred = current.creds[i];
      const uid = current.uid;
      close();
      if (cred) {
        postFill(uid, cred);
        console.info(`[Zero-Knowledge Autofill] 已選擇帳號填入: ${cred.username || "(未填帳號名稱)"}`);
      }
    }

    function onKeydown(e, el, uid, creds) {
      if (!isOpen() || anchorEl !== el) {
        if (e.key === "ArrowDown" && e.isTrusted && creds.length > 0) {
          e.preventDefault();
          open(el, uid, creds);
        }
        return;
      }
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setActive((activeIdx + 1) % current.creds.length);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActive((activeIdx - 1 + current.creds.length) % current.creds.length);
      } else if (e.key === "Enter") {
        if (!e.isTrusted) return;
        e.preventDefault();
        e.stopPropagation();
        pick(activeIdx);
      } else if (e.key === "Escape" || e.key === "Tab") {
        close();
      }
    }

    function bind(el, uid, creds) {
      if (!el || attached.has(el)) return;
      attached.add(el);
      el.addEventListener("focus", () => {
        // 欄位已有內容（已填入或使用者正在輸入）時不自動跳出，可按 ↓ 重新開啟
        if (!el.value && creds.length > 0) open(el, uid, creds);
      });
      el.addEventListener("keydown", (e) => onKeydown(e, el, uid, creds));
      el.addEventListener("input", (e) => {
        if (e.isTrusted && anchorEl === el) close();
      });
    }

    // 掛載於密碼欄位與同表單的帳號欄位；填入時一律以密碼欄位 uid 為目標
    function attach(pwdEl, uid, creds) {
      const userEl = findSiblingUsernameInput(pwdEl);
      bind(pwdEl, uid, creds);
      if (userEl) bind(userEl, uid, creds);

      // 僅在欄位已取得焦點時立即開啟（例如頁面 autofocus），其餘等使用者點進欄位才開啟，
      // 避免頁面載入就跳出選單並蓋住下方的密碼欄
      const focused = [userEl, pwdEl].find((el) => el && isFocused(el));
      if (focused && !focused.value && !isOpen()) open(focused, uid, creds);
    }

    // closed shadow root 內的欄位，document.activeElement 只會是宿主，改用 :focus 判斷
    function isFocused(el) {
      try {
        return el === document.activeElement || el.matches(":focus");
      } catch {
        return false;
      }
    }

    document.addEventListener("mousedown", (e) => {
      if (!isOpen()) return;
      const path = e.composedPath();
      // 欄位在 closed shadow root 內時，事件路徑只看得到最外層宿主
      const anchorHost = getTopLevelHost(anchorEl);
      if (!path.includes(host) && !path.includes(anchorEl) && !path.includes(anchorHost)) close();
    }, true);
    window.addEventListener("scroll", position, { capture: true, passive: true });
    window.addEventListener("resize", position, { passive: true });

    return { attach };
  })();

  window.addEventListener("message", async (event) => {
    if (event.source !== window || !event.data) return;

    if (event.data.source === "SAF_MAIN_SENSOR" && event.data.type === "CLASSIFY_INPUT") {
      const { uid, features } = event.data;
      try {
        const { prob, latencyMs } = await enqueueInference(features);

        window.postMessage({
          source: "SAF_ISOLATED_WASM",
          type: "INFERENCE_RESULT",
          uid,
          prob,
          latencyMs
        }, "*");

        if (prob >= 0.85) {
          const originKey = getOriginKey();
          const creds = await fetchCredentialsForOrigin(originKey);
          console.info(`[Zero-Knowledge Autofill] 節點 ${uid} 取得 ${creds.length} 組帳號`);
          if (creds.length > 0) {
            // 不論幾組帳號都顯示選單，必須由使用者實際點選或按 Enter（isTrusted）才填入：
            // 頁面腳本可偽造 CLASSIFY_INPUT，若偵測到欄位就自動填入，密碼會被頁面上任何腳本取得。
            // 取不到欄位元素（偽造的 uid）時直接略過
            const el = await resolveAnchor(uid);
            if (el) {
              console.info(`[Zero-Knowledge Autofill] 節點 ${uid} 掛載帳號選單`);
              accountPicker.attach(el, uid, creds);
            } else {
              console.warn(`[Zero-Knowledge Autofill] 節點 ${uid} 無法定位欄位，略過`);
            }
          }
        }
      } catch (err) {
        console.error("[Edge-AI Wasm Error]", err);
      }
    }

    if (event.data.source === "SAF_MAIN_SENSOR" && event.data.type === "SUBMIT_CREDENTIALS") {
      const { password } = event.data;
      if (!password) return;
      const username = resolveSubmitUsername(event.data.username);

      const originKey = getOriginKey();
      upsertCachedCredential(originKey, username, password);

      chrome.runtime.sendMessage(
        {
          type: "SAVE_CREDENTIAL",
          origin: originKey,
          username: username || "",
          password
        },
        (res) => {
          if (chrome.runtime.lastError) return;
          if (res && res.status === "ok" && res.result) {
            console.info(`[Zero-Knowledge Autosave] 憑證狀態: ${res.result.status} (${res.result.domain})`);
          }
        }
      );
    }
  });
  
  window.addEventListener("SAF_SYNC_SUBMIT", (event) => {
    if (!event || typeof event.detail !== "string") return;
    let parsed = null;
    try {
      parsed = JSON.parse(event.detail);
    } catch {
      return;
    }
    const username = resolveSubmitUsername(parsed && parsed.username ? String(parsed.username) : "");
    const password = parsed && parsed.password ? String(parsed.password) : "";
    if (!password) return;

    const originKey = getOriginKey();
    upsertCachedCredential(originKey, username, password);

    chrome.runtime.sendMessage(
      {
        type: "SAVE_CREDENTIAL",
        origin: originKey,
        username,
        password
      },
      (res) => {
        if (chrome.runtime.lastError) return;
        if (res && res.status === "ok" && res.result) {
          console.info(`[Zero-Knowledge Autosave] 憑證狀態: ${res.result.status} (${res.result.domain})`);
        }
      }
    );
  });
})();