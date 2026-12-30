(() => {
  if (window.__localVaultInjected) {
    if (typeof window.__localVaultRefresh === "function") {
      window.__localVaultRefresh();
    }
    return;
  }
  window.__localVaultInjected = true;

  const ext = globalThis.browser ?? globalThis.chrome;
  let badgeHost = null;
  let dropdownHost = null;
  let activeAnchorEl = null;
  let overlayListenersAttached = false;
  let repositionRafId = null;
  let saveBannerHost = null;
  let lastPromptedKey = null;

  function isSameOriginTopFrame(win = window) {
    if (!win) return false;
    if (win.top === win.self) return true;
    try {
      return win.top.location.origin === win.location.origin;
    } catch {
      return false;
    }
  }

  function isElementVisible(
    el,
    getStyle = (node) => window.getComputedStyle(node),
    getRect = (node) => node.getBoundingClientRect()
  ) {
    if (!el || el.disabled || el.readOnly) return false;
    const style = getStyle(el);
    if (!style) return false;
    if (style.display === "none") return false;
    if (style.visibility === "hidden" || style.visibility === "collapse") return false;
    if (Number.parseFloat(style.opacity) === 0) return false;
    if (el.offsetParent === null && style.position !== "fixed") return false;
    const rect = getRect(el);
    return Boolean(rect && rect.width > 1 && rect.height > 1);
  }

  function setNativeInputValue(input, value) {
    const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    if (descriptor && typeof descriptor.set === "function") {
      descriptor.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
    input.dispatchEvent(new Event("blur", { bubbles: true }));
  }

  function findLoginFields(
    doc = document,
    visibleFn = isElementVisible
  ) {
    const allInputs = Array.from(doc.querySelectorAll("input"));
    const passwordInputs = allInputs.filter(
      (el) => (el.type || "").toLowerCase() === "password" && visibleFn(el)
    );
    const passwordInput = passwordInputs[0] || null;

    const candidateTextInputs = allInputs.filter((el) => {
      if (!visibleFn(el)) return false;
      const t = (el.type || "text").toLowerCase();
      return ["text", "email", "tel"].includes(t);
    });

    const isSearchLike = (el) => {
      const hint = `${el.name || ""} ${el.id || ""} ${el.autocomplete || ""} ${el.placeholder || ""}`.toLowerCase();
      return /search|query|filter|\bq\b/.test(hint);
    };

    let usernameInput =
      candidateTextInputs.find((el) => {
        const hint = `${el.name || ""} ${el.id || ""} ${el.autocomplete || ""} ${el.placeholder || ""}`.toLowerCase();
        return /user|email|login|account|identifier/.test(hint) && !isSearchLike(el);
      }) || null;

    if (!usernameInput && passwordInput?.form) {
      usernameInput =
        candidateTextInputs.find(
          (el) => el.form === passwordInput.form && !isSearchLike(el)
        ) || null;
    }

    return {
      usernameInput,
      passwordInput,
      passwordInputs,
    };
  }

  function isAutoSaveTrigger(target, passwordInput) {
    if (!target || typeof target.closest !== "function") return false;
    const btn = target.closest('button, input[type="submit"], [role="button"]');
    if (!btn) return false;
    const type = (btn.getAttribute?.("type") || btn.type || "").toLowerCase();
    const label = `${btn.textContent || ""} ${btn.getAttribute?.("aria-label") || ""} ${btn.value || ""}`.toLowerCase();
    if (/show|hide|toggle|reveal|cancel|forgot|reset|dismiss|close/.test(label)) {
      return false;
    }
    if (type === "submit") return true;
    if (type === "button") return false;
    if (passwordInput?.form && btn.form === passwordInput.form) return true;
    return false;
  }

  window.__localVaultGuards = {
    isSameOriginTopFrame,
    isElementVisible,
    findLoginFields,
    isAutoSaveTrigger,
  };

  function positionOverlays() {
    if (!activeAnchorEl) return;
    const rect = activeAnchorEl.getBoundingClientRect();
    if (badgeHost) {
      badgeHost.style.left = `${Math.max(0, rect.right - 34)}px`;
      badgeHost.style.top = `${rect.top + (rect.height - 22) / 2}px`;
    }
    if (dropdownHost) {
      dropdownHost.style.left = `${Math.max(8, rect.left)}px`;
      dropdownHost.style.top = `${rect.bottom + 4}px`;
    }
  }

  function scheduleReposition() {
    if (repositionRafId !== null) return;
    const raf = window.requestAnimationFrame || ((cb) => setTimeout(cb, 16));
    repositionRafId = raf(() => {
      repositionRafId = null;
      positionOverlays();
    });
  }

  function closeDropdown() {
    if (dropdownHost) {
      dropdownHost.remove();
      dropdownHost = null;
    }
  }

  function onOverlayKeydown(e) {
    if (e.key === "Escape") {
      closeDropdown();
    }
  }

  function onOverlayPointerDown(e) {
    if (!dropdownHost) return;
    if (e.target !== dropdownHost && e.target !== badgeHost) {
      closeDropdown();
    }
  }

  function attachOverlayListeners() {
    if (overlayListenersAttached) return;
    overlayListenersAttached = true;
    window.addEventListener("scroll", scheduleReposition, { capture: true, passive: true });
    window.addEventListener("resize", scheduleReposition, { passive: true });
    document.addEventListener("keydown", onOverlayKeydown, true);
    document.addEventListener("pointerdown", onOverlayPointerDown, true);
  }

  function detachOverlayListeners() {
    if (!overlayListenersAttached) return;
    overlayListenersAttached = false;
    window.removeEventListener("scroll", scheduleReposition, true);
    window.removeEventListener("resize", scheduleReposition);
    document.removeEventListener("keydown", onOverlayKeydown, true);
    document.removeEventListener("pointerdown", onOverlayPointerDown, true);
    if (repositionRafId !== null && typeof window.cancelAnimationFrame === "function") {
      window.cancelAnimationFrame(repositionRafId);
      repositionRafId = null;
    }
  }

  function clearBadgeAndDropdown() {
    if (badgeHost) {
      badgeHost.remove();
      badgeHost = null;
    }
    closeDropdown();
    activeAnchorEl = null;
    detachOverlayListeners();
  }

  function fillPair(username, password) {
    if (!isSameOriginTopFrame()) return;
    const { usernameInput, passwordInput } = findLoginFields();
    if (usernameInput && typeof username === "string") {
      setNativeInputValue(usernameInput, username);
    }
    if (passwordInput && typeof password === "string") {
      setNativeInputValue(passwordInput, password);
    }
  }

  function showDropdown(anchorEl, entries) {
    if (dropdownHost) {
      dropdownHost.remove();
      dropdownHost = null;
      return;
    }
    const rect = anchorEl.getBoundingClientRect();
    dropdownHost = document.createElement("div");
    dropdownHost.style.cssText = `position:fixed;left:${Math.max(8, rect.left)}px;top:${rect.bottom + 4}px;z-index:2147483647;`;
    const shadow = dropdownHost.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      .panel { min-width: 220px; max-width: 300px; background: #18181b; color: #f4f4f5; border: 1px solid rgba(255,255,255,0.16); border-radius: 10px; padding: 6px; font-family: system-ui, sans-serif; box-shadow: 0 10px 28px rgba(0,0,0,0.35); }
      .item { display: flex; flex-direction: column; width: 100%; text-align: left; background: transparent; border: 0; color: inherit; padding: 7px 9px; border-radius: 7px; cursor: pointer; font-size: 12px; }
      .item:hover { background: rgba(255,255,255,0.1); }
      .sub { color: #a1a1aa; font-size: 11px; }
    `;

    const panel = document.createElement("div");
    panel.className = "panel";

    for (const entry of entries) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "item";
      const titleEl = document.createElement("strong");
      titleEl.textContent = entry.title;
      const userEl = document.createElement("span");
      userEl.className = "sub";
      userEl.textContent = entry.username;
      btn.append(titleEl, userEl);
      btn.addEventListener("click", () => {
        fillPair(entry.username, entry.password);
        dropdownHost?.remove();
        dropdownHost = null;
      });
      panel.appendChild(btn);
    }

    shadow.append(style, panel);
    document.documentElement.appendChild(dropdownHost);
  }

  function renderInlineBadge(entries) {
    clearBadgeAndDropdown();
    if (!entries?.length || !isSameOriginTopFrame()) return;

    const { usernameInput, passwordInput } = findLoginFields();
    const anchor = usernameInput || passwordInput;
    if (!anchor) return;

    activeAnchorEl = anchor;
    const rect = anchor.getBoundingClientRect();
    badgeHost = document.createElement("div");
    badgeHost.style.cssText = `position:fixed;left:${Math.max(0, rect.right - 34)}px;top:${rect.top + (rect.height - 22) / 2}px;z-index:2147483646;`;
    const shadow = badgeHost.attachShadow({ mode: "closed" });

    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "AG";
    btn.title = "Fill with Airgap";
    btn.style.cssText =
      "width:26px;height:22px;border-radius:6px;border:1px solid rgba(255,255,255,0.2);background:#18181b;color:#f4f4f5;font:600 10px/1 system-ui,sans-serif;cursor:pointer;";
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      showDropdown(anchor, entries);
    });

    shadow.appendChild(btn);
    document.documentElement.appendChild(badgeHost);
    attachOverlayListeners();
  }

  function showSaveBanner(username, password) {
    const dedupeKey = `${username}\0${password}`;
    if (lastPromptedKey === dedupeKey) return;
    lastPromptedKey = dedupeKey;

    if (saveBannerHost) saveBannerHost.remove();
    saveBannerHost = document.createElement("div");
    saveBannerHost.style.cssText = "position:fixed;top:14px;right:14px;z-index:2147483647;";
    const shadow = saveBannerHost.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      .card { width: 290px; background: #18181b; color: #f4f4f5; border: 1px solid rgba(255,255,255,0.16); border-radius: 12px; padding: 12px 14px; font-family: system-ui, sans-serif; box-shadow: 0 12px 32px rgba(0,0,0,0.4); font-size: 13px; }
      .title { font-weight: 600; margin-bottom: 4px; }
      .sub { color: #a1a1aa; font-size: 12px; margin-bottom: 10px; word-break: break-all; }
      .row { display: flex; gap: 8px; justify-content: flex-end; }
      button { border-radius: 7px; padding: 6px 10px; font-size: 12px; cursor: pointer; border: 1px solid rgba(255,255,255,0.2); background: transparent; color: #f4f4f5; }
      .save { background: #f4f4f5; color: #18181b; border-color: transparent; font-weight: 600; }
    `;

    const card = document.createElement("div");
    card.className = "card";
    const title = document.createElement("div");
    title.className = "title";
    title.textContent = `Save login for ${window.location.hostname}?`;
    const sub = document.createElement("div");
    sub.className = "sub";
    sub.textContent = username;

    const saveErr = document.createElement("div");
    saveErr.style.cssText = "color:#f87171;font-size:11px;margin-bottom:8px;display:none;";

    const row = document.createElement("div");
    row.className = "row";
    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.addEventListener("click", () => {
      saveBannerHost?.remove();
      saveBannerHost = null;
    });

    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "save";
    saveBtn.textContent = "Save";
    saveBtn.addEventListener("click", async () => {
      saveErr.style.display = "none";
      try {
        const resp = await ext.runtime.sendMessage({
          type: "SAVE_CREDENTIAL",
          title: document.title || window.location.hostname,
          url: window.location.href,
          username,
          password,
        });
        if (!resp?.ok) {
          saveErr.textContent = resp?.error || "Could not save — unlock Airgap desktop app.";
          saveErr.style.display = "block";
          return;
        }
        saveBannerHost?.remove();
        saveBannerHost = null;
      } catch (err) {
        saveErr.textContent = err?.message || "Could not reach Airgap desktop app.";
        saveErr.style.display = "block";
      }
    });

    row.append(dismissBtn, saveBtn);
    card.append(title, sub, saveErr, row);
    shadow.append(style, card);
    document.documentElement.appendChild(saveBannerHost);
  }

  function checkAndPromptAutoSave() {
    if (!isSameOriginTopFrame()) return;
    const { usernameInput, passwordInput } = findLoginFields();
    if (!usernameInput || !passwordInput) return;
    const username = usernameInput.value.trim();
    const password = passwordInput.value;
    if (username && password) {
      showSaveBanner(username, password);
    }
  }

  // Native <form> submit + SPA/formless Enter & button-click login detection
  document.addEventListener("submit", () => checkAndPromptAutoSave(), true);
  document.addEventListener(
    "keydown",
    (e) => {
      if (e.key === "Enter" && e.target instanceof HTMLInputElement) {
        checkAndPromptAutoSave();
      }
    },
    true
  );
  document.addEventListener(
    "click",
    (e) => {
      if (!e.target?.closest?.('button, input[type="submit"], [role="button"]')) return;
      const { passwordInput } = findLoginFields();
      if (isAutoSaveTrigger(e.target, passwordInput)) {
        checkAndPromptAutoSave();
      }
    },
    true
  );

  async function refreshCredentialsBadge() {
    if (!isSameOriginTopFrame()) return;
    const { usernameInput, passwordInput } = findLoginFields();
    if (!usernameInput && !passwordInput) {
      clearBadgeAndDropdown();
      return;
    }
    try {
      const resp = await ext.runtime.sendMessage({
        type: "GET_CREDENTIALS",
        url: window.location.href,
      });
      if (resp?.ok && resp?.data?.type === "credentials") {
        renderInlineBadge(resp.data.entries);
      } else {
        clearBadgeAndDropdown();
      }
    } catch {
      clearBadgeAndDropdown();
    }
  }

  window.__localVaultRefresh = refreshCredentialsBadge;

  if (ext?.runtime?.onMessage?.addListener) {
    ext.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (msg?.type === "FILL_CREDENTIAL") {
        fillPair(msg.username, msg.password);
        sendResponse({ ok: true });
      } else if (msg?.type === "FILL_GENERATED_PASSWORD") {
        if (!isSameOriginTopFrame()) {
          sendResponse({ ok: false });
          return;
        }
        const { passwordInputs } = findLoginFields();
        for (const input of passwordInputs) {
          setNativeInputValue(input, msg.password);
        }
        sendResponse({ ok: passwordInputs.length > 0 });
      }
    });
  }

  refreshCredentialsBadge();
})();
