export const NATIVE_HOST_NAME = "com.localvault.host";
export const IPC_PROTOCOL_VERSION = 1;

/**
 * Translates an internal extension message into a versioned `IpcRequest`
 * matching `native-host/src/protocol.rs`.
 */
export function buildIpcRequest(msg, id = globalThis.crypto?.randomUUID?.() ?? String(Date.now())) {
  if (!msg || typeof msg.type !== "string") {
    throw new Error("Invalid extension message");
  }

  switch (msg.type) {
    case "PING":
      return { version: IPC_PROTOCOL_VERSION, id, command: { type: "ping" } };
    case "GET_STATUS":
      return { version: IPC_PROTOCOL_VERSION, id, command: { type: "get_status" } };
    case "GET_CREDENTIALS":
      return {
        version: IPC_PROTOCOL_VERSION,
        id,
        command: { type: "get_credentials_for_domain", url: String(msg.url || "") },
      };
    case "SAVE_CREDENTIAL":
      return {
        version: IPC_PROTOCOL_VERSION,
        id,
        command: {
          type: "save_new_credential",
          title: String(msg.title || ""),
          url: String(msg.url || ""),
          username: String(msg.username || ""),
          password: String(msg.password || ""),
        },
      };
    case "LOCK_VAULT":
      return { version: IPC_PROTOCOL_VERSION, id, command: { type: "lock_vault" } };
    default:
      throw new Error(`Unsupported message type: ${msg.type}`);
  }
}

export async function injectContentScript(ext, tabId) {
  if (!ext?.scripting?.executeScript || typeof tabId !== "number") return;
  await ext.scripting.executeScript({
    target: { tabId },
    files: ["content.js"],
  });
}

export async function handleExtensionMessage(msg, ext = globalThis.browser ?? globalThis.chrome) {
  if (msg?.type === "INJECT_CONTENT_SCRIPT") {
    await injectContentScript(ext, msg.tabId);
    return { ok: true };
  }

  const ipcReq = buildIpcRequest(msg);
  // Forward directly to native host without caching any credentials in memory or storage.
  return await ext.runtime.sendNativeMessage(NATIVE_HOST_NAME, ipcReq);
}

const ext = globalThis.browser ?? globalThis.chrome;
if (ext?.runtime?.onMessage) {
  ext.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    handleExtensionMessage(msg, ext)
      .then((resp) => sendResponse(resp))
      .catch((err) => sendResponse({ ok: false, error: err?.message || String(err) }));
    return true;
  });
}

if (ext?.commands?.onCommand) {
  ext.commands.onCommand.addListener(async (command) => {
    if (command !== "autofill-active-tab") return;
    const tabs = await ext.tabs.query({ active: true, currentWindow: true });
    const tabId = tabs?.[0]?.id;
    if (typeof tabId === "number") {
      await injectContentScript(ext, tabId);
    }
  });
}
