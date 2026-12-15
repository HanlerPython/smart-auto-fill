(() => {
  let sessionPromise = null;
  let inferenceQueue = Promise.resolve();
  const originCredentialCache = new Map();
  const inFlightRequests = new Map();

  function getOriginKey() {
    if (window.location.protocol === "file:") {
      return window.location.href;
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

  function fetchCredentialForOrigin(originKey) {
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
          resolve(null);
          return;
        }

        if (res && res.status === "ok" && res.credential) {
          originCredentialCache.set(originKey, res.credential);
          resolve(res.credential);
        } else if (res && (res.status === "not_found" || res.status === "cancelled" || res.status === "locked")) {
          console.info(`[Zero-Knowledge IPC] 略過自動填入 (${res.status})`);
          resolve(null);
        } else {
          console.warn("[Zero-Knowledge IPC] 未填寫:", res);
          resolve(null);
        }
      });
    });

    inFlightRequests.set(originKey, reqPromise);
    return reqPromise;
  }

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
          const credential = await fetchCredentialForOrigin(originKey);
          if (credential) {
            window.postMessage({
              source: "SAF_ISOLATED_WASM",
              type: "FILL_CREDENTIALS",
              targetUid: uid,
              credential
            }, "*");
          }
        }
      } catch (err) {
        console.error("[Edge-AI Wasm Error]", err);
      }
    }

    if (event.data.source === "SAF_MAIN_SENSOR" && event.data.type === "SUBMIT_CREDENTIALS") {
      const { username, password } = event.data;
      if (!password) return;

      const originKey = getOriginKey();
      originCredentialCache.set(originKey, { username: username || "", password });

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
    const username = parsed && parsed.username ? String(parsed.username) : "";
    const password = parsed && parsed.password ? String(parsed.password) : "";
    if (!password) return;

    const originKey = getOriginKey();
    originCredentialCache.set(originKey, { username, password });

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