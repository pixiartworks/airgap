const tauriCore = window.__TAURI__?.core;
const tauriEvent = window.__TAURI__?.event;

async function invoke(cmd, args = {}) {
  if (!tauriCore?.invoke) {
    throw new Error("Tauri IPC unavailable");
  }
  return tauriCore.invoke(cmd, args);
}

const views = {
  setup: document.getElementById("view-setup"),
  unlock: document.getElementById("view-unlock"),
  vault: document.getElementById("view-vault"),
};

const entryDialog = document.getElementById("entry-dialog");
const settingsDialog = document.getElementById("settings-dialog");
let clipboardTimer = null;

function showView(name) {
  for (const [key, el] of Object.entries(views)) {
    el.hidden = key !== name;
  }
}

function scorePassword(pw) {
  let score = 0;
  if (pw.length >= 8) score += 25;
  if (pw.length >= 14) score += 25;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score += 20;
  if (/\d/.test(pw)) score += 15;
  if (/[^A-Za-z0-9]/.test(pw)) score += 15;
  return Math.min(100, score);
}

async function refreshStatus() {
  const status = await invoke("get_vault_status");
  document.getElementById("vault-path-caption").textContent = status.vault_path;
  document.getElementById("auto-lock-select").value =
    status.auto_lock_minutes == null ? "never" : String(status.auto_lock_minutes);
  const nativeSection = document.getElementById("native-host-settings");
  if (nativeSection) {
    nativeSection.hidden = !status.socket_path;
  }

  if (!status.initialized) {
    showView("setup");
    return;
  }
  if (!status.unlocked) {
    showView("unlock");
    document.getElementById("unlock-password").focus();
    return;
  }
  showView("vault");
  await refreshEntries();
}

async function refreshEntries() {
  const query = document.getElementById("search-input").value.trim();
  const entries = await invoke("list_entries", { query: query || null });
  const container = document.getElementById("entry-list");
  container.textContent = "";

  if (!entries.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = query ? "No matching credentials." : "Your vault is empty. Click + New to add a credential.";
    container.appendChild(empty);
    return;
  }

  for (const entry of entries) {
    const card = document.createElement("article");
    card.className = "entry-card";

    const top = document.createElement("div");
    top.className = "entry-top";

    const mono = document.createElement("div");
    mono.className = "monogram";
    mono.textContent = (entry.title || "?").slice(0, 2).toUpperCase();

    const meta = document.createElement("div");
    meta.className = "entry-meta";

    const title = document.createElement("div");
    title.className = "entry-title";
    title.textContent = entry.title;

    const sub = document.createElement("div");
    sub.className = "entry-sub";
    sub.textContent = [entry.domain || entry.url || "No URL", entry.username].filter(Boolean).join(" · ");

    meta.append(title, sub);
    top.append(mono, meta);

    const actions = document.createElement("div");
    actions.className = "entry-actions";

    const copyUserBtn = document.createElement("button");
    copyUserBtn.type = "button";
    copyUserBtn.className = "btn btn-ghost btn-sm";
    copyUserBtn.textContent = "Copy User";
    copyUserBtn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(entry.username);
    });

    const copyPassBtn = document.createElement("button");
    copyPassBtn.type = "button";
    copyPassBtn.className = "btn btn-ghost btn-sm";
    copyPassBtn.textContent = "Copy Pass";
    copyPassBtn.addEventListener("click", async () => {
      try {
        const secs = await invoke("copy_password", { id: entry.id });
        startClipboardCountdown(secs);
      } catch (err) {
        showToastError(String(err));
      }
    });

    const revealBtn = document.createElement("button");
    revealBtn.type = "button";
    revealBtn.className = "btn btn-ghost btn-sm";
    revealBtn.textContent = "Reveal";

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn btn-ghost btn-sm";
    editBtn.textContent = "Edit";

    let revealedEl = null;
    revealBtn.addEventListener("click", async () => {
      if (revealedEl) {
        revealedEl.remove();
        revealedEl = null;
        revealBtn.textContent = "Reveal";
        return;
      }
      try {
        const pw = await invoke("reveal_password", { id: entry.id });
        revealedEl = document.createElement("div");
        revealedEl.className = "revealed-secret";
        revealedEl.textContent = pw;
        card.appendChild(revealedEl);
        revealBtn.textContent = "Hide";
      } catch (err) {
        showToastError(String(err));
      }
    });

    editBtn.addEventListener("click", async () => {
      try {
        const details = await invoke("get_entry_details", { id: entry.id });
        openEntryDialog(details);
      } catch (err) {
        showToastError(String(err));
      }
    });

    actions.append(copyUserBtn, copyPassBtn, revealBtn, editBtn);
    card.append(top, actions);
    container.appendChild(card);
  }
}

function showToastError(msg) {
  if (clipboardTimer) {
    clearInterval(clipboardTimer);
    clipboardTimer = null;
  }
  const banner = document.getElementById("clipboard-banner");
  banner.textContent = msg;
  banner.hidden = false;
  clipboardTimer = setTimeout(() => {
    banner.hidden = true;
    clipboardTimer = null;
  }, 4000);
}

function startClipboardCountdown(seconds) {
  if (clipboardTimer) {
    clearInterval(clipboardTimer);
    clearTimeout(clipboardTimer);
  }
  const banner = document.getElementById("clipboard-banner");
  banner.textContent = "";
  const prefix = document.createTextNode("Password copied — clearing clipboard in ");
  const counter = document.createElement("strong");
  counter.id = "clipboard-countdown";
  const suffix = document.createTextNode("s");
  let remaining = seconds;
  counter.textContent = String(remaining);
  banner.append(prefix, counter, suffix);
  banner.hidden = false;
  clipboardTimer = setInterval(() => {
    remaining -= 1;
    if (remaining <= 0) {
      clearInterval(clipboardTimer);
      clipboardTimer = null;
      banner.hidden = true;
    } else {
      counter.textContent = String(remaining);
    }
  }, 1000);
}

function openEntryDialog(entry = null) {
  document.getElementById("entry-dialog-title").textContent = entry ? "Edit Credential" : "New Credential";
  document.getElementById("entry-id").value = entry?.id || "";
  document.getElementById("entry-title").value = entry?.title || "";
  document.getElementById("entry-url").value = entry?.url || "";
  document.getElementById("entry-username").value = entry?.username || "";
  const pwInput = document.getElementById("entry-password");
  pwInput.type = "password";
  pwInput.value = entry?.password || "";
  document.getElementById("entry-totp").value = entry?.totp_secret || "";
  document.getElementById("entry-notes").value = entry?.notes || "";
  document.getElementById("entry-error").hidden = true;
  document.getElementById("btn-delete-entry").hidden = !entry;
  entryDialog.showModal();
}

function randomCharsetIndex(maxExclusive) {
  const range = 0x100000000;
  const limit = Math.floor(range / maxExclusive) * maxExclusive;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) {
      return buf[0] % maxExclusive;
    }
  }
}

function generateStrongPassword(len = 20) {
  const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_";
  const chars = [];
  for (let i = 0; i < len; i += 1) {
    chars.push(charset[randomCharsetIndex(charset.length)]);
  }
  return chars.join("");
}

document.getElementById("setup-password").addEventListener("input", (e) => {
  const s = scorePassword(e.target.value);
  document.getElementById("strength-bar").style.width = `${s}%`;
  document.getElementById("strength-label").textContent =
    s >= 80 ? "Strong passphrase" : s >= 50 ? "Moderate passphrase" : "Weak passphrase";
});

document.getElementById("setup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = document.getElementById("setup-password").value;
  const confirm = document.getElementById("setup-confirm").value;
  const errEl = document.getElementById("setup-error");
  errEl.hidden = true;
  if (pw !== confirm) {
    errEl.textContent = "Passwords do not match.";
    errEl.hidden = false;
    return;
  }
  try {
    await invoke("create_vault", { masterPassword: pw });
    document.getElementById("setup-form").reset();
    await refreshStatus();
  } catch (err) {
    errEl.textContent = String(err);
    errEl.hidden = false;
  }
});

document.getElementById("unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pwInput = document.getElementById("unlock-password");
  const errEl = document.getElementById("unlock-error");
  errEl.hidden = true;
  try {
    await invoke("unlock_vault", { masterPassword: pwInput.value });
    pwInput.value = "";
    await refreshStatus();
  } catch (err) {
    errEl.textContent = String(err);
    errEl.hidden = false;
    pwInput.select();
  }
});

document.getElementById("search-input").addEventListener("input", () => {
  refreshEntries().catch(() => {});
});

document.getElementById("btn-new").addEventListener("click", () => openEntryDialog(null));
document.getElementById("btn-lock").addEventListener("click", async () => {
  try {
    await invoke("lock_vault");
    await refreshStatus();
  } catch (err) {
    showToastError(String(err));
  }
});
document.getElementById("btn-settings").addEventListener("click", () => {
  document.getElementById("settings-status").hidden = true;
  settingsDialog.showModal();
});

document.getElementById("entry-dialog-close").addEventListener("click", () => entryDialog.close());
document.getElementById("btn-cancel-entry").addEventListener("click", () => entryDialog.close());
document.getElementById("settings-dialog-close").addEventListener("click", () => settingsDialog.close());

entryDialog.addEventListener("close", () => {
  entryDialog.returnValue = "";
});
settingsDialog.addEventListener("close", () => {
  settingsDialog.returnValue = "";
});

document.getElementById("btn-generate-pw").addEventListener("click", () => {
  const input = document.getElementById("entry-password");
  input.type = "text";
  input.value = generateStrongPassword();
});

document.getElementById("entry-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("entry-error");
  errEl.hidden = true;
  try {
    await invoke("upsert_entry", {
      entry: {
        id: document.getElementById("entry-id").value || null,
        title: document.getElementById("entry-title").value,
        url: document.getElementById("entry-url").value || null,
        username: document.getElementById("entry-username").value,
        password: document.getElementById("entry-password").value,
        totp_secret: document.getElementById("entry-totp").value || null,
        notes: document.getElementById("entry-notes").value || null,
      },
    });
    entryDialog.close();
    await refreshEntries();
  } catch (err) {
    errEl.textContent = String(err);
    errEl.hidden = false;
  }
});

document.getElementById("btn-delete-entry").addEventListener("click", async () => {
  const id = document.getElementById("entry-id").value;
  if (!id) return;
  try {
    await invoke("delete_entry", { id });
    entryDialog.close();
    await refreshEntries();
  } catch (err) {
    const errEl = document.getElementById("entry-error");
    errEl.textContent = String(err);
    errEl.hidden = false;
  }
});

document.getElementById("auto-lock-select").addEventListener("change", async (e) => {
  const val = e.target.value;
  try {
    await invoke("update_auto_lock", { minutes: val === "never" ? null : Number(val) });
  } catch (err) {
    showSettingsStatus(String(err));
  }
});

function showSettingsStatus(msg) {
  const el = document.getElementById("settings-status");
  el.textContent = msg;
  el.hidden = false;
}

document.getElementById("btn-rotate-pw").addEventListener("click", async () => {
  try {
    await invoke("rotate_master_password", {
      oldPassword: document.getElementById("rotate-old").value,
      newPassword: document.getElementById("rotate-new").value,
    });
    document.getElementById("rotate-old").value = "";
    document.getElementById("rotate-new").value = "";
    showSettingsStatus("Master password updated.");
  } catch (err) {
    showSettingsStatus(String(err));
  }
});

document.getElementById("btn-export-backup").addEventListener("click", async () => {
  try {
    await invoke("export_encrypted_backup", {
      destPath: document.getElementById("backup-path").value,
    });
    showSettingsStatus("Encrypted backup exported.");
  } catch (err) {
    showSettingsStatus(String(err));
  }
});

document.getElementById("btn-import-backup").addEventListener("click", async () => {
  try {
    const count = await invoke("import_encrypted_backup", {
      srcPath: document.getElementById("backup-path").value,
      backupPassword: document.getElementById("import-pw").value,
    });
    document.getElementById("import-pw").value = "";
    showSettingsStatus(`Imported ${count} entries.`);
    await refreshEntries();
  } catch (err) {
    showSettingsStatus(String(err));
  }
});

document.getElementById("btn-install-native").addEventListener("click", async () => {
  try {
    const paths = await invoke("install_native_hosts", {
      chromeId: document.getElementById("native-chrome-id").value || null,
      firefoxId: document.getElementById("native-firefox-id").value || null,
    });
    showSettingsStatus(`Registered ${paths.length} native host manifest(s).`);
  } catch (err) {
    showSettingsStatus(String(err));
  }
});

if (tauriEvent?.listen) {
  tauriEvent.listen("vault-state-changed", () => {
    refreshStatus().catch(() => {});
  });
  tauriEvent.listen("credential-saved", () => {
    refreshEntries().catch(() => {});
  });
}

refreshStatus().catch(() => {});
