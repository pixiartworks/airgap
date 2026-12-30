import { generatePassword } from "./lib/password-gen.js";

const ext = globalThis.browser ?? globalThis.chrome;
let activeTabId = null;
let activeTabUrl = null;

function sendBg(msg) {
  return ext.runtime.sendMessage(msg);
}

function getGenOptions() {
  return {
    length: Number(document.getElementById("gen-length").value),
    upper: document.getElementById("opt-upper").checked,
    lower: document.getElementById("opt-lower").checked,
    digits: document.getElementById("opt-digits").checked,
    symbols: document.getElementById("opt-symbols").checked,
  };
}

function refreshGeneratedPassword() {
  const opts = getGenOptions();
  document.getElementById("gen-length-val").textContent = String(opts.length);
  try {
    document.getElementById("gen-output").value = generatePassword(opts);
  } catch {
    document.getElementById("opt-lower").checked = true;
    document.getElementById("gen-output").value = generatePassword({ ...opts, lower: true });
  }
  // Store only non-sensitive generator preferences.
  ext.storage?.local?.set({ genPrefs: opts }).catch?.(() => {});
}

async function initPopup() {
  const saved = await ext.storage?.local?.get?.("genPrefs").catch?.(() => null);
  if (saved?.genPrefs) {
    document.getElementById("gen-length").value = String(saved.genPrefs.length ?? 20);
    document.getElementById("opt-upper").checked = saved.genPrefs.upper ?? true;
    document.getElementById("opt-lower").checked = saved.genPrefs.lower ?? true;
    document.getElementById("opt-digits").checked = saved.genPrefs.digits ?? true;
    document.getElementById("opt-symbols").checked = saved.genPrefs.symbols ?? true;
  }
  refreshGeneratedPassword();

  const tabs = await ext.tabs.query({ active: true, currentWindow: true });
  activeTabId = tabs?.[0]?.id ?? null;
  activeTabUrl = tabs?.[0]?.url ?? null;

  if (typeof activeTabId === "number" && activeTabUrl?.startsWith("http")) {
    await sendBg({ type: "INJECT_CONTENT_SCRIPT", tabId: activeTabId }).catch(() => {});
  }

  const statusEl = document.getElementById("status-banner");
  const lockBtn = document.getElementById("btn-lock");
  const credSection = document.getElementById("credentials-section");
  const credList = document.getElementById("credentials-list");

  try {
    const statusResp = await sendBg({ type: "GET_STATUS" });
    if (!statusResp?.ok) {
      statusEl.textContent = statusResp?.error || "Airgap desktop app is not running.";
      return;
    }

    if (statusResp.data?.locked) {
      statusEl.textContent = "Vault is locked. Unlock it in the Airgap desktop app.";
      lockBtn.hidden = true;
      credSection.hidden = true;
      return;
    }

    statusEl.textContent = `Vault unlocked (${statusResp.data?.entry_count ?? 0} entries)`;
    lockBtn.hidden = false;

    if (activeTabUrl && activeTabUrl.startsWith("http")) {
      const credResp = await sendBg({ type: "GET_CREDENTIALS", url: activeTabUrl });
      if (credResp?.ok && credResp.data?.type === "credentials") {
        credSection.hidden = false;
        document.getElementById("domain-heading").textContent = `Logins for ${credResp.data.domain}`;
        credList.textContent = "";

        if (!credResp.data.entries.length) {
          credList.textContent = "No saved credentials for this domain.";
        } else {
          for (const entry of credResp.data.entries) {
            const row = document.createElement("div");
            row.className = "cred-item";
            const meta = document.createElement("div");
            meta.className = "cred-meta";
            const title = document.createElement("div");
            title.className = "cred-title";
            title.textContent = entry.title;
            const user = document.createElement("div");
            user.className = "cred-user";
            user.textContent = entry.username;
            meta.append(title, user);

            const fillBtn = document.createElement("button");
            fillBtn.type = "button";
            fillBtn.className = "btn btn-primary btn-sm";
            fillBtn.textContent = "Fill";
            fillBtn.addEventListener("click", async () => {
              if (typeof activeTabId !== "number") return;
              try {
                await ext.tabs.sendMessage(activeTabId, {
                  type: "FILL_CREDENTIAL",
                  username: entry.username,
                  password: entry.password,
                });
                window.close();
              } catch {
                statusEl.textContent = "Cannot autofill on this tab (restricted page).";
              }
            });

            row.append(meta, fillBtn);
            credList.appendChild(row);
          }
        }
      }
    }
  } catch {
    statusEl.textContent = "Unable to reach Airgap Native Messaging host.";
  }
}

document.getElementById("btn-lock").addEventListener("click", async () => {
  await sendBg({ type: "LOCK_VAULT" });
  await initPopup();
});

document.getElementById("btn-regen").addEventListener("click", refreshGeneratedPassword);
document.getElementById("gen-length").addEventListener("input", refreshGeneratedPassword);
for (const id of ["opt-upper", "opt-lower", "opt-digits", "opt-symbols"]) {
  document.getElementById(id).addEventListener("change", refreshGeneratedPassword);
}

document.getElementById("btn-copy-gen").addEventListener("click", async () => {
  const btn = document.getElementById("btn-copy-gen");
  const pw = document.getElementById("gen-output").value;
  try {
    await navigator.clipboard.writeText(pw);
    const prev = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => {
      btn.textContent = prev;
    }, 1500);
  } catch {
    document.getElementById("status-banner").textContent = "Failed to copy password to clipboard.";
  }
});

document.getElementById("btn-fill-gen").addEventListener("click", async () => {
  if (typeof activeTabId !== "number") return;
  const pw = document.getElementById("gen-output").value;
  try {
    await ext.tabs.sendMessage(activeTabId, { type: "FILL_GENERATED_PASSWORD", password: pw });
    window.close();
  } catch {
    document.getElementById("status-banner").textContent = "Cannot fill password on this tab (restricted page).";
  }
});

initPopup();
