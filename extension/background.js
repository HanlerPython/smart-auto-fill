const HOST_NAME = "com.saf.vault_host";

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || !message.type) return;

  if (message.type === "REQUEST_AUTOFILL") {
    console.log("[Zero-Knowledge BG] 收到自動填入請求:", message.origin);
    chrome.runtime.sendNativeMessage(
      HOST_NAME,
      { action: "GET_CREDENTIAL", origin: message.origin },
      (response) => {
        if (chrome.runtime.lastError) {
          console.warn("[Zero-Knowledge BG] Native Host 錯誤:", chrome.runtime.lastError.message);
          sendResponse({ status: "error", error: chrome.runtime.lastError.message });
        } else {
          sendResponse(response);
        }
      }
    );
    return true;
  }

  if (message.type === "SAVE_CREDENTIAL") {
    console.log("[Zero-Knowledge BG] 收到儲存憑證請求:", message.origin, message.username);
    chrome.runtime.sendNativeMessage(
      HOST_NAME,
      {
        action: "SAVE_CREDENTIAL",
        origin: message.origin,
        username: message.username || "",
        password: message.password || ""
      },
      (response) => {
        if (chrome.runtime.lastError) {
          console.warn("[Zero-Knowledge BG] 儲存通訊失敗:", chrome.runtime.lastError.message);
          sendResponse({ status: "error", error: chrome.runtime.lastError.message });
        } else {
          console.log("[Zero-Knowledge BG] Native Host 儲存回應:", response);
          sendResponse(response);
        }
      }
    );
    return true;
  }
});