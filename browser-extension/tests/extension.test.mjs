import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

import { CHARSETS, generatePassword, randomIndex } from "../lib/password-gen.js";
import {
  NATIVE_HOST_NAME,
  IPC_PROTOCOL_VERSION,
  buildIpcRequest,
  handleExtensionMessage,
} from "../background.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");

function loadContentGuards() {
  const source = fs.readFileSync(path.join(extDir, "content.js"), "utf8");
  const mockWin = {
    location: { origin: "https://example.com", href: "https://example.com/login", hostname: "example.com" },
    getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1", position: "static" }),
    addEventListener: () => {},
    removeEventListener: () => {},
  };
  mockWin.top = mockWin;
  mockWin.self = mockWin;
  const mockDoc = {
    querySelectorAll: () => [],
    addEventListener: () => {},
    removeEventListener: () => {},
    documentElement: { appendChild: () => {} },
    title: "Login",
  };
  const context = {
    window: mockWin,
    document: mockDoc,
    chrome: { runtime: { onMessage: { addListener: () => {} }, sendMessage: async () => ({ ok: false }) } },
    HTMLInputElement: function HTMLInputElement() {},
    Element: function Element() {},
  };
  vm.runInNewContext(source, context, { filename: "content.js" });
  return mockWin.__localVaultGuards;
}

test("manifest.json enforces MV3, strict CSP, minimal permissions, and cross-browser background", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual(manifest.permissions, ["nativeMessaging", "activeTab", "scripting", "storage"]);
  assert.ok(!manifest.permissions.includes("<all_urls>"));
  assert.ok(!manifest.host_permissions);
  assert.ok(manifest.content_security_policy.extension_pages.includes("connect-src 'none'"));
  assert.equal(manifest.background.service_worker, "background.js");
  assert.deepEqual(manifest.background.scripts, ["background.js"]);
  assert.equal(manifest.background.type, "module");
  assert.equal(manifest.browser_specific_settings.gecko.id, "local-vault@localvault.internal");
});

test("password generator enforces length bounds, all enabled charsets, and bias-free sampling", () => {
  const pwDefault = generatePassword();
  assert.equal(pwDefault.length, 20);
  assert.ok([...pwDefault].some((c) => CHARSETS.upper.includes(c)));
  assert.ok([...pwDefault].some((c) => CHARSETS.lower.includes(c)));
  assert.ok([...pwDefault].some((c) => CHARSETS.digits.includes(c)));
  assert.ok([...pwDefault].some((c) => CHARSETS.symbols.includes(c)));

  assert.equal(generatePassword({ length: 4 }).length, 12);
  assert.equal(generatePassword({ length: 128 }).length, 64);
  assert.throws(() =>
    generatePassword({ upper: false, lower: false, digits: false, symbols: false })
  );

  for (let i = 0; i < 200; i += 1) {
    const idx = randomIndex(17);
    assert.ok(idx >= 0 && idx < 17);
  }
});

test("content.js runtime guards reject hidden, disabled, readonly inputs and cross-origin iframes", () => {
  const { isElementVisible, isSameOriginTopFrame } = loadContentGuards();
  const visibleEl = { disabled: false, readOnly: false, offsetParent: {} };
  const okStyle = () => ({ display: "block", visibility: "visible", opacity: "1", position: "static" });
  const okRect = () => ({ width: 180, height: 32 });

  assert.equal(isElementVisible(visibleEl, okStyle, okRect), true);
  assert.equal(isElementVisible({ ...visibleEl, disabled: true }, okStyle, okRect), false);
  assert.equal(isElementVisible({ ...visibleEl, readOnly: true }, okStyle, okRect), false);
  assert.equal(
    isElementVisible(visibleEl, () => ({ ...okStyle(), display: "none" }), okRect),
    false
  );
  assert.equal(
    isElementVisible(visibleEl, () => ({ ...okStyle(), visibility: "hidden" }), okRect),
    false
  );
  assert.equal(
    isElementVisible(visibleEl, () => ({ ...okStyle(), opacity: "0" }), okRect),
    false
  );
  assert.equal(
    isElementVisible({ ...visibleEl, offsetParent: null }, okStyle, okRect),
    false
  );
  assert.equal(
    isElementVisible(
      { ...visibleEl, offsetParent: null },
      () => ({ ...okStyle(), position: "fixed" }),
      okRect
    ),
    true
  );
  assert.equal(
    isElementVisible(visibleEl, okStyle, () => ({ width: 0, height: 0 })),
    false
  );

  // Frame guards
  const selfWin = { location: { origin: "https://github.com" } };
  selfWin.top = selfWin;
  selfWin.self = selfWin;
  assert.equal(isSameOriginTopFrame(selfWin), true);

  const crossOriginIframe = {
    self: {},
    location: { origin: "https://evil.com" },
    top: {
      get location() {
        throw new Error("SecurityError");
      },
    },
  };
  assert.equal(isSameOriginTopFrame(crossOriginIframe), false);
});

test("content.js ignores header search bars and non-submit helper buttons", () => {
  const { findLoginFields, isAutoSaveTrigger } = loadContentGuards();
  const loginForm = { id: "login-form" };
  const searchBar = {
    type: "text",
    name: "q",
    id: "global-search",
    autocomplete: "off",
    placeholder: "Search documentation",
    form: null,
    disabled: false,
    readOnly: false,
    offsetParent: {},
  };
  const userInput = {
    type: "text",
    name: "login_field",
    id: "u",
    autocomplete: "username",
    placeholder: "Username",
    form: loginForm,
    disabled: false,
    readOnly: false,
    offsetParent: {},
  };
  const pwInput = {
    type: "password",
    name: "pw",
    id: "p",
    form: loginForm,
    disabled: false,
    readOnly: false,
    offsetParent: {},
  };
  const mockDoc = { querySelectorAll: () => [searchBar, userInput, pwInput] };
  const found = findLoginFields(mockDoc, () => true);
  assert.equal(found.usernameInput, userInput);
  assert.equal(found.passwordInput, pwInput);

  // When there is no explicit username hint, fallback must still skip header search bar
  const mockDocOnlySearch = { querySelectorAll: () => [searchBar, pwInput] };
  const foundOnlySearch = findLoginFields(mockDocOnlySearch, () => true);
  assert.equal(foundOnlySearch.usernameInput, null);

  const showPwBtn = {
    closest: () => ({
      getAttribute: (k) => (k === "type" ? "button" : k === "aria-label" ? "Show password" : ""),
      type: "button",
      textContent: "Show",
      value: "",
      form: loginForm,
    }),
  };
  const submitBtn = {
    closest: () => ({
      getAttribute: (k) => (k === "type" ? "submit" : ""),
      type: "submit",
      textContent: "Sign in",
      value: "",
      form: loginForm,
    }),
  };
  assert.equal(isAutoSaveTrigger(showPwBtn, pwInput), false);
  assert.equal(isAutoSaveTrigger(submitBtn, pwInput), true);
});

test("background bridge translates messages into versioned IpcRequest payloads", async () => {
  const sent = [];
  const injected = [];
  const mockExt = {
    runtime: {
      async sendNativeMessage(host, req) {
        sent.push({ host, req });
        return { version: 1, id: req.id, ok: true, data: { type: "pong" }, error: null };
      },
    },
    scripting: {
      async executeScript(opts) {
        injected.push(opts);
      },
    },
  };

  await handleExtensionMessage({ type: "GET_STATUS" }, mockExt);
  await handleExtensionMessage(
    { type: "GET_CREDENTIALS", url: "https://github.com/login" },
    mockExt
  );
  await handleExtensionMessage(
    {
      type: "SAVE_CREDENTIAL",
      title: "GitHub",
      url: "https://github.com/login",
      username: "alice",
      password: "secret",
    },
    mockExt
  );
  await handleExtensionMessage({ type: "LOCK_VAULT" }, mockExt);
  await handleExtensionMessage({ type: "INJECT_CONTENT_SCRIPT", tabId: 42 }, mockExt);

  assert.equal(sent.length, 4);
  assert.ok(sent.every((s) => s.host === NATIVE_HOST_NAME));
  assert.ok(sent.every((s) => s.req.version === IPC_PROTOCOL_VERSION));
  assert.equal(sent[0].req.command.type, "get_status");
  assert.equal(sent[1].req.command.type, "get_credentials_for_domain");
  assert.equal(sent[2].req.command.type, "save_new_credential");
  assert.equal(sent[3].req.command.type, "lock_vault");
  assert.deepEqual(injected[0], { target: { tabId: 42 }, files: ["content.js"] });
  assert.throws(() => buildIpcRequest({ type: "UNKNOWN_CMD" }));
});
