"use strict";

// ---------- helpers ----------
const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
const IS_WAILS = !!(window.go && window.go.main && window.go.main.App);
const sid = (id) => (id === undefined || id === null ? "" : String(id));

function wailsAPI() {
  const A = window.go.main.App;
  const num = (id) => (id === "" || id === undefined || id === null ? 0 : Number(id));
  const withStrId = (list) => (list || []).map((d) => ({ ...d, id: sid(d.id) }));
  return {
    ListMemos: async () => withStrId(await A.ListMemos()),
    SaveMemo: (id, t, c) => A.SaveMemo(num(id), t, c),
    DeleteMemo: (id) => A.DeleteMemo(num(id)),
    UploadAttachment: async (memoId, file) => {
      const buf = new Uint8Array(await file.arrayBuffer());
      let bin = "";
      for (let i = 0; i < buf.length; i += 32768) bin += String.fromCharCode(...buf.subarray(i, i + 32768));
      return A.UploadAttachment(num(memoId), file.name || "粘贴的图片.png", btoa(bin));
    },
    DeleteAttachment: (id) => A.DeleteAttachment(id),
    GetAttachmentData: (id) => A.GetAttachmentData(id),
    DownloadAttachment: (id) => A.DownloadAttachment(id),
    VaultStatus: () => A.VaultStatus(),
    SetupVault: (p) => A.SetupVault(p),
    UnlockVault: (p) => A.UnlockVault(p),
    LockVault: () => A.LockVault(),
    ChangeMaster: (o, n) => A.ChangeMaster(o, n),
    ListCreds: async () => withStrId(await A.ListCreds()),
    GetPassword: (id) => A.GetPassword(num(id)),
    GetCVV: (id) => A.GetCVV(num(id)),
    SaveCred: (id, sn, u, un, pw, nt, cat, extra, cvv) => A.SaveCred(num(id), sn, u, un, pw, nt, cat || "website", extra || "", cvv || ""),
    DeleteCred: (id) => A.DeleteCred(num(id)),
    GeneratePassword: () => A.GeneratePassword(),
    CopyText: (t, autoClear) => A.CopyText(t, !!autoClear),
    ListSubs: async () => withStrId(await A.ListSubs()),
    SaveSub: (id, n, e, rd, pr, nt, ar, url, un, pw, pm) => A.SaveSub(num(id), n, e, rd, pr, nt, ar, url || "", un || "", pw || "", pm || 12),
    RenewSub: (id) => A.RenewSub(num(id)),
    GetSubPassword: (id) => A.GetSubPassword(num(id)),
    Favicon: (host) => A.Favicon(host),
    DeleteSub: (id) => A.DeleteSub(num(id)),
    CheckReminders: () => A.CheckReminders(),
    GetSettings: () => A.GetSettings(),
    SaveSettings: (dto) => A.SaveSettings(dto),
    Presets: () => A.Presets(),
    TestEmail: (dto) => A.TestEmail(dto),
    TestWeChat: (k) => A.TestWeChat(k),
    TestIYUU: (t) => A.TestIYUU(t),
    GetDataDir: () => A.GetDataDir(),
    OpenDataDir: () => A.OpenDataDir(),
    OpenURL: (u) => A.OpenURL(u),
    GetSyncConfig: () => A.GetSyncConfig(),
    SaveSyncConfig: (url, token) => A.SaveSyncConfig(url, token),
    SyncNow: () => A.SyncNow(),
  };
}

/* ---- web crypto: must match Go (PBKDF2-SHA256 600k + AES-GCM, base64(iv||ct)) ---- */
const b64enc = (bytes) => btoa(String.fromCharCode(...bytes));
const b64dec = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function deriveKey(password, saltBytes) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: saltBytes, iterations: 600000, hash: "SHA-256" }, base, 256);
  return crypto.subtle.importKey("raw", bits, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
async function vaultEncrypt(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv); out.set(ct, iv.length);
  return b64enc(out);
}
async function vaultDecrypt(key, enc) {
  const raw = b64dec(enc);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12) }, key, raw.slice(12));
  return new TextDecoder().decode(pt);
}
function generatePasswordJS(length) {
  const lower = "abcdefghjkmnpqrstuvwxyz", upper = "ABCDEFGHJKMNPQRSTUVWXYZ", digits = "23456789", symbols = "!@#$%^&*()-_=+";
  const all = lower + upper + digits + symbols;
  const pick = (set) => set[crypto.getRandomValues(new Uint32Array(1))[0] % set.length];
  const chars = [pick(lower), pick(upper), pick(digits), pick(symbols)];
  while (chars.length < length) chars.push(pick(all));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

function webAPI() {
  const vault = { key: null, cache: new Map(), subCache: new Map() };
  async function req(method, path, body) {
    const res = await fetch(path, {
      method,
      headers: body !== undefined ? { "Content-Type": "application/json" } : {},
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (res.status === 401) showLoginOverlay();
      throw new Error(data.error || ("请求失败（" + res.status + "）"));
    }
    return data;
  }
  return {
    ListMemos: () => req("GET", "/api/memos"),
    SaveMemo: async (id, title, content) => {
      const cur = state.memos.find((m) => sid(m.id) === sid(id));
      return req("POST", "/api/memos", { id: sid(id), title, content, createdAt: cur ? cur.createdAtRaw : "" });
    },
    DeleteMemo: (id) => req("DELETE", "/api/memos/" + encodeURIComponent(id)),
    UploadAttachment: async (memoId, file) => {
      const fd = new FormData();
      fd.append("file", file, file.name || "粘贴的图片.png");
      const res = await fetch("/api/memos/" + encodeURIComponent(memoId) + "/attachments", { method: "POST", body: fd });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || ("上传失败（" + res.status + "）"));
      return data;
    },
    DeleteAttachment: (id) => req("DELETE", "/api/attachments/" + encodeURIComponent(id)),
    VaultStatus: async () => {
      const meta = await req("GET", "/api/vault/meta");
      return { initialized: meta.initialized, unlocked: !!vault.key };
    },
    SetupVault: async (password) => {
      if (!password || password.length < 6) throw new Error("主密码至少需要 6 位");
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const key = await deriveKey(password, salt);
      const verifier = await vaultEncrypt(key, "xiaoguanjia-vault-v1");
      await req("POST", "/api/vault/meta", { salt: b64enc(salt), verifier, creds: [] });
      vault.key = key;
      return true;
    },
    UnlockVault: async (password) => {
      const meta = await req("GET", "/api/vault/meta");
      if (!meta.initialized) return false;
      const key = await deriveKey(password, b64dec(meta.salt));
      try {
        if (await vaultDecrypt(key, meta.verifier) !== "xiaoguanjia-vault-v1") return false;
      } catch { return false; }
      vault.key = key;
      return true;
    },
    LockVault: async () => { vault.key = null; vault.cache.clear(); vault.subCache.clear(); },
    ChangeMaster: async (oldPw, newPw) => {
      if (!newPw || newPw.length < 6) throw new Error("新主密码至少需要 6 位");
      const meta = await req("GET", "/api/vault/meta");
      const oldKey = await deriveKey(oldPw, b64dec(meta.salt));
      try {
        if (await vaultDecrypt(oldKey, meta.verifier) !== "xiaoguanjia-vault-v1") throw new Error("原主密码不正确");
      } catch { throw new Error("原主密码不正确"); }
      const creds = await req("GET", "/api/creds");
      const newSalt = crypto.getRandomValues(new Uint8Array(16));
      const newKey = await deriveKey(newPw, newSalt);
      const reEncrypted = [];
      for (const c of creds) {
        let enc = "", cvvEnc = "";
        if (c.passwordEnc) enc = await vaultEncrypt(newKey, await vaultDecrypt(oldKey, c.passwordEnc));
        if (c.cvvEnc) cvvEnc = await vaultEncrypt(newKey, await vaultDecrypt(oldKey, c.cvvEnc));
        reEncrypted.push({ uuid: c.id, passwordEnc: enc, cvvEnc });
      }
      const reEncryptedSubs = [];
      const subs = await req("GET", "/api/subs");
      for (const s of subs) {
        let enc = "";
        if (s.passwordEnc) enc = await vaultEncrypt(newKey, await vaultDecrypt(oldKey, s.passwordEnc));
        reEncryptedSubs.push({ uuid: s.id, passwordEnc: enc });
      }
      const verifier = await vaultEncrypt(newKey, "xiaoguanjia-vault-v1");
      await req("POST", "/api/vault/meta", { salt: b64enc(newSalt), verifier, creds: reEncrypted, subs: reEncryptedSubs });
      vault.key = newKey;
      vault.cache.clear();
    },
    ListCreds: async () => {
      const creds = await req("GET", "/api/creds");
      vault.cache.clear();
      for (const c of creds) vault.cache.set(sid(c.id), { pw: c.passwordEnc || "", cvv: c.cvvEnc || "" });
      return creds.map(({ passwordEnc, cvvEnc, ...rest }) => ({ ...rest, hasCvv: !!cvvEnc }));
    },
    GetPassword: async (id) => {
      if (!vault.key) throw new Error("保险箱未解锁");
      const ent = vault.cache.get(sid(id));
      const enc = ent ? ent.pw : "";
      return enc ? vaultDecrypt(vault.key, enc) : "";
    },
    GetCVV: async (id) => {
      if (!vault.key) throw new Error("保险箱未解锁");
      const ent = vault.cache.get(sid(id));
      const enc = ent ? ent.cvv : "";
      return enc ? vaultDecrypt(vault.key, enc) : "";
    },
    SaveCred: async (id, siteName, url, username, password, notes, category, extra, cvv) => {
      if (!siteName || !siteName.trim()) throw new Error("名称不能为空");
      if (!vault.key) throw new Error("保险箱未解锁");
      const cur = state.creds.find((c) => sid(c.id) === sid(id));
      const enc = password ? await vaultEncrypt(vault.key, password) : "";
      const cvvEnc = cvv ? await vaultEncrypt(vault.key, cvv) : "";
      const res = await req("POST", "/api/creds", {
        id: sid(id), siteName, url, username, passwordEnc: enc, notes,
        category: category || "website", extra: extra || "", cvvEnc,
        createdAt: cur ? cur.createdAt : "",
      });
      vault.cache.set(sid(res.id), { pw: enc, cvv: cvvEnc });
      return res;
    },
    DeleteCred: (id) => req("DELETE", "/api/creds/" + encodeURIComponent(id)),
    GeneratePassword: async () => generatePasswordJS(16),
    CopyText: async (text, autoClear) => {
      await navigator.clipboard.writeText(text);
      if (autoClear) setTimeout(async () => {
        try { if (await navigator.clipboard.readText() === text) await navigator.clipboard.writeText(""); } catch { /* ignore */ }
      }, 30000);
    },
    ListSubs: async () => {
      const subs = await req("GET", "/api/subs");
      vault.subCache.clear();
      for (const s of subs) vault.subCache.set(sid(s.id), s.passwordEnc || "");
      return subs.map(({ passwordEnc, ...rest }) => rest);
    },
    GetSubPassword: async (id) => {
      if (!vault.key) throw new Error("保险箱已锁定");
      const enc = vault.subCache.get(sid(id)) || "";
      return enc ? vaultDecrypt(vault.key, enc) : "";
    },
    SaveSub: async (id, name, expiry, remindDays, price, notes, autoRenew, url, username, password, periodMonths) => {
      const cur = state.subs.find((s) => sid(s.id) === sid(id));
      let enc;
      if (vault.key) {
        enc = password ? await vaultEncrypt(vault.key, password) : "";
      } else if (password) {
        throw new Error("请先在「账号密码」里解锁保险箱，再保存订阅密码");
      } else {
        enc = vault.subCache.get(sid(id)) || "";
      }
      const res = await req("POST", "/api/subs", {
        id: sid(id), name, expiryDate: expiry, remindDays, price, notes, autoRenew,
        url: url || "", username: username || "", passwordEnc: enc,
        periodMonths: periodMonths || 12,
        createdAt: cur ? cur.createdAt : "",
      });
      vault.subCache.set(sid(res.id), enc);
      return res;
    },
    RenewSub: async (id) => (await req("POST", "/api/subs/renew", { id: sid(id) })).expiry,
    DeleteSub: (id) => req("DELETE", "/api/subs/" + encodeURIComponent(id)),
    CheckReminders: async () => (await req("POST", "/api/remind/check")).message,
    GetSettings: () => req("GET", "/api/settings"),
    SaveSettings: (dto) => req("PUT", "/api/settings", dto),
    Presets: async () => [
      { name: "QQ 邮箱", host: "smtp.qq.com", port: 465, tlsMode: "implicit", note: "需要在 QQ 邮箱设置中开启 SMTP 服务并生成授权码" },
      { name: "163 邮箱", host: "smtp.163.com", port: 465, tlsMode: "implicit", note: "需要在 163 邮箱设置中开启 SMTP 服务并生成授权码" },
      { name: "Gmail", host: "smtp.gmail.com", port: 465, tlsMode: "implicit", note: "需要开启两步验证并生成应用专用密码" },
      { name: "Outlook", host: "smtp-mail.outlook.com", port: 587, tlsMode: "starttls", note: "使用 Outlook 账号密码或应用密码" },
    ],
    TestEmail: async (dto) => {
      try { await req("POST", "/api/test/email", dto); return "测试邮件已发送，请查收邮箱（包括垃圾邮件文件夹）"; }
      catch (e) { return "发送失败：" + e.message; }
    },
    TestWeChat: async (sendKey) => {
      if (!sendKey || !sendKey.trim()) return "请先填写 SendKey";
      try { await req("POST", "/api/test/wechat", { sendKey }); return "测试微信已发送，请打开微信查看"; }
      catch (e) { return "发送失败：" + e.message; }
    },
    TestIYUU: async (token) => {
      if (!token || !token.trim()) return "请先填写 IYUU 令牌";
      try { await req("POST", "/api/test/iyuu", { token }); return "测试微信已发送，请打开微信查看"; }
      catch (e) { return "发送失败：" + e.message; }
    },
    GetDataDir: async () => "服务器 MySQL 数据库",
    OpenDataDir: async () => {},
    OpenURL: async (u) => { window.open(u.startsWith("http") ? u : "https://" + u, "_blank"); },
    GetSyncToken: () => req("GET", "/api/sync-token"),
    RegenerateSyncToken: () => req("POST", "/api/sync-token/regenerate"),
    ChangeLoginPassword: (oldPassword, newPassword) => req("POST", "/api/password", { oldPassword, newPassword }),
    Logout: () => req("POST", "/api/logout"),
  };
}

const API = IS_WAILS ? wailsAPI() : webAPI();
const App = () => API;

/* ---- web login overlay ---- */
function showLoginOverlay() {
  if (IS_WAILS || $("#login-overlay")) return;
  const div = document.createElement("div");
  div.id = "login-overlay";
  div.className = "modal-overlay";
  div.style.zIndex = "200";
  div.innerHTML =
    '<div class="modal" style="max-width:400px"><div class="modal-body" style="padding-top:26px">' +
    '<div class="lock-icon" style="margin:0 auto 14px">' + ICONS.shield + '</div>' +
    '<img class="login-logo" src="logo.svg" alt="">' +
    '<h2 id="login-title" style="text-align:center;margin:0 0 8px">登录小管家</h2>' +
    '<p class="lock-desc" id="login-hint" style="text-align:center">请输入登录密码。</p>' +
    '<div class="f-group"><label class="f-label">登录密码</label><input type="password" id="login-pw" placeholder="登录密码"></div>' +
    '<button class="btn btn-primary btn-block" id="login-btn">登录</button></div></div>';
  document.body.appendChild(div);
  $("#login-pw").focus();
  const submit = async () => {
    const mode = div.dataset.mode || "login";
    try {
      const res = await fetch(mode === "setup" ? "/api/setup" : "/api/login", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: $("#login-pw").value }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "登录失败");
      div.remove();
      await init();
      if (mode === "setup") toast("设置成功，同步令牌可在「设置」里查看", "success");
    } catch (e) { toastErr(e); }
  };
  $("#login-btn").onclick = submit;
  $("#login-pw").addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
}

async function webBootCheck() {
  const res = await fetch("/api/state");
  const st = await res.json();
  if (!st.initialized) {
    showLoginOverlay();
    const div = $("#login-overlay");
    div.dataset.mode = "setup";
    $("#login-title").textContent = "设置登录密码";
    $("#login-hint").textContent = "第一次使用，先给网页版设置一个登录密码（至少 6 位）。";
    $("#login-btn").textContent = "设置并进入";
    return false;
  }
  if (!st.authed) { showLoginOverlay(); return false; }
  return true;
}
const esc = (s) => String(s == null ? "" : s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;").replace(/'/g, "&#39;");

const ICONS = {
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.5" y2="16.5"/></svg>',
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>',
  eyeOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/><line x1="3" y1="3" x2="21" y2="21"/></svg>',
  pencil: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
  ext: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>',
  note: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>',
  key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4.5"/><path d="M11.2 11.8 20 3"/><path d="M16 7l3 3"/></svg>',
  bell: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
  mail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/></svg>',
  chat: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z"/></svg>',
  folder: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  sliders: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="20" y2="18"/><circle cx="9" cy="6" r="2.2" fill="currentColor" stroke="none"/><circle cx="15" cy="12" r="2.2" fill="currentColor" stroke="none"/><circle cx="7" cy="18" r="2.2" fill="currentColor" stroke="none"/></svg>',
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/><line x1="4.9" y1="4.9" x2="6.3" y2="6.3"/><line x1="17.7" y1="17.7" x2="19.1" y2="19.1"/><line x1="4.9" y1="19.1" x2="6.3" y2="17.7"/><line x1="17.7" y1="6.3" x2="19.1" y2="4.9"/></svg>',
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>',
  upload: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>',
};

// ---------- state ----------
const state = {
  view: "memos",
  memos: [],
  creds: [],
  subs: [],
  settings: null,
  presets: [],
  vault: { initialized: false, unlocked: false },
  memoQuery: "",
  credQuery: "",
  credCategory: "all",
  dataDir: "",
  syncConfig: null,
  syncToken: "",
};

function toast(msg, type) {
  const t = document.createElement("div");
  t.className = "toast" + (type ? " " + type : "");
  t.textContent = msg;
  $("#toast-root").appendChild(t);
  setTimeout(() => { t.classList.add("out"); setTimeout(() => t.remove(), 260); }, 3200);
}
function toastErr(e) { toast(String(e && e.message ? e.message : e), "error"); }

// ---------- modal ----------
function openModal(title, bodyHTML, footHTML) {
  const root = $("#modal-root");
  root.innerHTML =
    '<div class="modal-overlay" id="modal-overlay"><div class="modal">' +
    '<div class="modal-head"><div class="modal-title">' + esc(title) + '</div>' +
    '<button class="icon-btn" id="modal-close">' + ICONS.x + '</button></div>' +
    '<div class="modal-body">' + bodyHTML + '</div>' +
    '<div class="modal-foot">' + footHTML + '</div></div></div>';
  $("#modal-close").onclick = closeModal;
  $("#modal-overlay").addEventListener("mousedown", (e) => { if (e.target.id === "modal-overlay") closeModal(); });
}
function closeModal() { $("#modal-root").innerHTML = ""; }

function confirmModal(title, text, confirmLabel, onConfirm) {
  openModal(title,
    '<p style="line-height:1.65;color:var(--muted)">' + esc(text) + '</p>',
    '<span class="spacer"></span><button class="btn" id="cf-cancel">取消</button>' +
    '<button class="btn btn-danger" id="cf-ok">' + esc(confirmLabel) + '</button>');
  $("#cf-cancel").onclick = closeModal;
  $("#cf-ok").onclick = async () => { closeModal(); await onConfirm(); };
}

// ---------- navigation ----------
function switchView(v) {
  state.view = v;
  $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
  render();
}
function render() {
  if (state.view === "memos") renderMemos();
  else if (state.view === "vault") renderVault();
  else if (state.view === "subs") renderSubs();
  else renderSettings();
}
function updateSubBadge() {
  const n = state.subs.filter((s) => s.daysLeft <= 7).length;
  const b = $("#nav-sub-badge");
  b.textContent = n > 0 ? String(n) : "";
  b.classList.toggle("hidden", n === 0);
}

// ---------- memos ----------
async function refreshMemos() {
  state.memos = (await App().ListMemos()) || [];
}
function memoBodyHTML() {
  const q = state.memoQuery.trim().toLowerCase();
  const list = state.memos.filter((m) => !q || m.title.toLowerCase().includes(q) || m.content.toLowerCase().includes(q));
  let body;
  if (state.memos.length === 0) {
    body = '<div class="empty-state"><div class="es-icon">' + ICONS.note + '</div><h3>还没有备忘</h3><p>随手记点东西：想法、清单、临时记的号码……<br>都存在这台电脑上。</p><button class="btn btn-primary" id="memo-new2">' + ICONS.plus + '新建备忘</button></div>';
  } else if (list.length === 0) {
    body = '<div class="empty-state"><div class="es-icon">' + ICONS.search + '</div><h3>没找到相关备忘</h3><p>换个关键词试试。</p></div>';
  } else {
    body = '<div class="memo-grid">' + list.map((m) => {
      const atts = m.attachments || [];
      const firstImg = atts.find((a) => a.isImage);
      return '<div class="card memo-card" data-id="' + m.id + '">' +
      (firstImg ? (IS_WAILS ? '<img class="memo-thumb" data-att-thumb="' + firstImg.id + '" alt="">' : '<img class="memo-thumb" src="/api/attachments/' + firstImg.id + '" alt="">') : '') +
      '<div class="memo-title">' + esc(m.title) + '</div>' +
      '<div class="memo-snippet">' + esc(m.content || "（无内容）") + '</div>' +
      '<div class="memo-foot"><span class="memo-time">' + esc(m.updatedAt) + '</span>' +
      (atts.length ? '<span class="memo-att-count" title="附件">📎 ' + atts.length + '</span>' : '') +
      '<span class="memo-actions"><button class="icon-btn" data-act="edit" title="编辑">' + ICONS.pencil + '</button>' +
      '<button class="icon-btn danger" data-act="del" title="删除">' + ICONS.trash + '</button></span></div></div>';
    }).join("") + '</div>';
  }
  return body;
}
function bindMemoCards() {
  if (IS_WAILS) $$("[data-att-thumb]").forEach(async (img) => {
    try { img.src = await App().GetAttachmentData(img.dataset.attThumb); } catch {}
  });
  const nb = $("#memo-new2"); if (nb) nb.onclick = () => memoEditor(null);
  $$(".memo-card").forEach((card) => {
    const id = card.dataset.id;
    const memo = state.memos.find((m) => sid(m.id) === id);
    card.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-act]");
      if (btn && btn.dataset.act === "del") {
        confirmModal("删除备忘", "确定要删除备忘「" + memo.title + "」吗？删除后无法恢复。", "删除", async () => {
          try { await App().DeleteMemo(id); await refreshMemos(); renderMemos(); toast("已删除", "success"); } catch (err) { toastErr(err); }
        });
        return;
      }
      memoEditor(memo);
    });
  });
}
function updateMemoBody() {
  const el = $("#memo-body");
  if (!el) { renderMemos(); return; }
  el.innerHTML = memoBodyHTML();
  bindMemoCards();
}
function renderMemos() {
  $("#view").innerHTML =
    '<div class="view-head"><div><div class="view-title">备忘录</div><div class="view-sub">共 ' + state.memos.length + ' 条备忘</div></div>' +
    '<span class="head-spacer"></span>' +
    '<div class="search-box">' + ICONS.search + '<input type="text" id="memo-search" placeholder="搜索备忘…" value="' + esc(state.memoQuery) + '"></div>' +
    '<button class="btn btn-primary" id="memo-new">' + ICONS.plus + '新建备忘</button></div>' +
    '<div id="memo-body">' + memoBodyHTML() + '</div>';
  const inp = $("#memo-search");
  let composing = false;
  inp.addEventListener("compositionstart", () => { composing = true; });
  inp.addEventListener("compositionend", () => { composing = false; state.memoQuery = inp.value; updateMemoBody(); });
  inp.addEventListener("input", (e) => { if (composing || e.isComposing) return; state.memoQuery = e.target.value; updateMemoBody(); });
  $("#memo-new").onclick = () => memoEditor(null);
  bindMemoCards();
}
function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / 1024 / 1024).toFixed(1) + " MB";
}
function memoEditor(memo) {
  const isNew = !memo;
  const pending = []; // files chosen before first save (new memo)
  let atts = memo ? (memo.attachments || []).slice() : [];
  const attSection = '<div class="f-group"><label class="f-label">图片与附件</label>' +
      '<div id="me-atts" class="att-list"></div>' +
      '<button type="button" class="btn btn-sm" id="me-att-add">' + ICONS.upload + '添加图片/附件</button>' +
      '<input type="file" id="me-att-file" multiple hidden accept="image/png,image/jpeg,image/gif,image/webp,image/bmp,.pdf,.txt,.md,.zip,.doc,.docx,.xls,.xlsx,.ppt,.pptx,.csv,.json,.mp3,.mp4">' +
      '<div class="f-hint">单个上限 10MB，每条最多 20 个；也可以直接粘贴图片。' + (IS_WAILS ? '附件保存在本机，开启同步后与网页版互通。' : '') + '</div></div>';
  openModal(isNew ? "新建备忘" : "编辑备忘",
    '<div class="f-group"><label class="f-label">标题</label><input type="text" id="me-title" placeholder="给这条备忘起个标题" value="' + esc(memo ? memo.title : "") + '"></div>' +
    '<div class="f-group"><label class="f-label">内容</label><textarea id="me-content" rows="9" placeholder="写点什么…">' + esc(memo ? memo.content : "") + '</textarea></div>' +
    attSection +
    (memo ? '<div class="f-hint">最后修改：' + esc(memo.updatedAt) + '</div>' : ''),
    (isNew ? '' : '<button class="btn btn-ghost-danger" id="me-del">删除</button>') +
    '<span class="spacer"></span><button class="btn" id="me-cancel">取消</button><button class="btn btn-primary" id="me-save">保存</button>');
  $("#me-title").focus();
  $("#me-cancel").onclick = closeModal;
  if (!isNew) $("#me-del").onclick = () => confirmModal("删除备忘", "确定要删除这条备忘吗？附件也会一并删除，无法恢复。", "删除", async () => {
    try { await App().DeleteMemo(memo.id); await refreshMemos(); renderMemos(); toast("已删除", "success"); } catch (e) { toastErr(e); }
  });
  function renderAtts() {
    const box = $("#me-atts");
    if (!box) return;
    const items = atts.map((a) =>
      '<div class="att-item">' +
      (a.isImage ? (IS_WAILS ? '<img class="att-thumb" data-att-thumb="' + a.id + '" data-att-view="' + a.id + '" alt="" title="点击看大图">'
                             : '<a href="/api/attachments/' + a.id + '" target="_blank" rel="noopener"><img class="att-thumb" src="/api/attachments/' + a.id + '" alt=""></a>')
                 : '<span class="att-file-icon">📄</span>') +
      '<span class="att-name" title="' + esc(a.name) + '">' + esc(a.name) + '</span>' +
      '<span class="att-size">' + fmtSize(a.size) + '</span>' +
      (IS_WAILS ? '<button type="button" class="icon-btn" data-att-dl="' + a.id + '" title="下载">' + ICONS.upload + '</button>'
                : '<a class="icon-btn" href="/api/attachments/' + a.id + '?download=1" title="下载">' + ICONS.upload + '</a>') +
      '<button type="button" class="icon-btn danger" data-att-del="' + a.id + '" title="删除附件">' + ICONS.trash + '</button></div>');
    const pend = pending.map((f, i) =>
      '<div class="att-item att-pending"><span class="att-file-icon">' + (f.type.startsWith("image/") ? "🖼️" : "📄") + '</span>' +
      '<span class="att-name" title="' + esc(f.name) + '">' + esc(f.name) + '</span>' +
      '<span class="att-size">' + fmtSize(f.size) + ' · 保存后上传</span>' +
      '<button type="button" class="icon-btn danger" data-pend-del="' + i + '" title="移除">' + ICONS.trash + '</button></div>');
    box.innerHTML = items.concat(pend).join("") || '<div class="f-hint">暂无附件</div>';
    $$("[data-att-del]", box).forEach((b) => b.onclick = async () => {
      try {
        await App().DeleteAttachment(b.dataset.attDel);
        atts = atts.filter((a) => a.id !== b.dataset.attDel);
        if (memo) memo.attachments = atts;
        renderAtts(); toast("附件已删除", "success");
      } catch (e) { toastErr(e); }
    });
    $$("[data-pend-del]", box).forEach((b) => b.onclick = () => { pending.splice(Number(b.dataset.pendDel), 1); renderAtts(); });
    if (IS_WAILS) {
      $$("[data-att-thumb]", box).forEach(async (img) => {
        try { img.src = await App().GetAttachmentData(img.dataset.attThumb); } catch {}
      });
      $$("[data-att-view]", box).forEach((img) => img.onclick = async () => {
        try {
          const uri = await App().GetAttachmentData(img.dataset.attView);
          const ov = document.createElement("div");
          ov.style.cssText = "position:fixed;inset:0;background:rgba(0,0,0,.8);z-index:9999;display:flex;align-items:center;justify-content:center;cursor:zoom-out";
          ov.innerHTML = '<img src="' + uri + '" style="max-width:92vw;max-height:92vh;border-radius:8px" alt="">';
          ov.onclick = () => ov.remove();
          document.body.appendChild(ov);
        } catch (e) { toastErr(e); }
      });
      $$("[data-att-dl]", box).forEach((b) => b.onclick = async () => {
        try { const path = await App().DownloadAttachment(b.dataset.attDl); if (path) toast("已保存到 " + path, "success"); }
        catch (e) { toastErr(e); }
      });
    }
  }
  async function addFiles(files) {
    for (const f of files) {
      if (f.size > 10 * 1024 * 1024) { toast("「" + f.name + "」超过 10MB，已跳过", "error"); continue; }
      if (atts.length + pending.length >= 20) { toast("每条备忘最多 20 个附件", "error"); break; }
      if (memo) {
        try { atts.push(await App().UploadAttachment(memo.id, f)); memo.attachments = atts; }
        catch (e) { toastErr(e); }
      } else pending.push(f);
    }
    renderAtts();
  }
  {
    renderAtts();
    const fileInp = $("#me-att-file");
    $("#me-att-add").onclick = () => fileInp.click();
    fileInp.onchange = () => { addFiles(Array.from(fileInp.files)); fileInp.value = ""; };
    $("#me-content").addEventListener("paste", (e) => {
      const files = Array.from((e.clipboardData || {}).files || []).filter((f) => f.type.startsWith("image/"));
      if (files.length) { e.preventDefault(); addFiles(files.map((f) => new File([f], f.name || ("粘贴图片-" + Date.now() + ".png"), { type: f.type }))); }
    });
  }
  $("#me-save").onclick = async () => {
    try {
      const saved = await App().SaveMemo(memo ? memo.id : "", $("#me-title").value, $("#me-content").value);
      const savedId = saved && typeof saved === "object" ? saved.id : saved;
      if (pending.length && savedId) {
        for (const f of pending) {
          try { await App().UploadAttachment(savedId, f); } catch (e) { toastErr(e); }
        }
      }
      closeModal(); await refreshMemos(); renderMemos(); toast("已保存", "success");
    } catch (e) { toastErr(e); }
  };
}

// ---------- vault ----------
const CRED_CATEGORIES = [
  { key: "website", label: "网站信息" },
  { key: "bank", label: "银行账号" },
  { key: "app", label: "APP账号信息" },
];
function catLabel(key) {
  const c = CRED_CATEGORIES.find((x) => x.key === key);
  return c ? c.label : "网站信息";
}
function catOptions(selected) {
  return CRED_CATEGORIES.map((c) => '<option value="' + c.key + '"' + (c.key === selected ? " selected" : "") + '>' + c.label + '</option>').join("");
}

async function refreshVault() {
  state.vault = await App().VaultStatus();
  if (state.vault.unlocked) state.creds = (await App().ListCreds()) || [];
  else state.creds = [];
}
const AVATAR_COLORS = ["#5b8cff", "#7c5cff", "#1d9d66", "#dd8500", "#e5484d", "#0ea5b7", "#d94f9e", "#6b7280"];
function avatarColor(name) {
  let h = 0; for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
  return AVATAR_COLORS[h % AVATAR_COLORS.length];
}
function renderVault() {
  if (!state.vault.initialized) {
    $("#view").innerHTML =
      '<div class="view-head"><div><div class="view-title">账号密码</div><div class="view-sub">加密保存你的网站账号</div></div></div>' +
      '<div class="lock-wrap"><div class="card lock-card">' +
      '<div class="lock-icon">' + ICONS.shield + '</div><h2>设置主密码</h2>' +
      '<p class="lock-desc">所有账号密码都会用主密码加密后保存在这台电脑上。<br>以后每次打开保险箱，都需要输入这个主密码。</p>' +
      '<div class="lock-warn">请牢记主密码：它不会上传到任何地方，忘记后已保存的密码将无法找回。</div>' +
      '<div class="f-group"><label class="f-label">主密码（至少 6 位）</label><input type="password" id="v-pw1" placeholder="设置一个只有你知道的密码"></div>' +
      '<div class="f-group"><label class="f-label">再输入一次</label><input type="password" id="v-pw2" placeholder="重复输入主密码"></div>' +
      '<button class="btn btn-primary btn-block" id="v-setup">设置并进入保险箱</button></div></div>';
    $("#v-pw1").focus();
    $("#v-setup").onclick = async () => {
      const p1 = $("#v-pw1").value, p2 = $("#v-pw2").value;
      if (p1 !== p2) { toast("两次输入的主密码不一致", "error"); return; }
      try { await App().SetupVault(p1); await refreshVault(); renderVault(); toast("主密码设置成功", "success"); } catch (e) { toastErr(e); }
    };
    return;
  }
  if (!state.vault.unlocked) {
    $("#view").innerHTML =
      '<div class="view-head"><div><div class="view-title">账号密码</div><div class="view-sub">保险箱已锁定</div></div></div>' +
      '<div class="lock-wrap"><div class="card lock-card" id="lock-card">' +
      '<div class="lock-icon">' + ICONS.lock + '</div><h2>保险箱已锁定</h2>' +
      '<p class="lock-desc">输入主密码解锁，查看你保存的账号密码。</p>' +
      '<div class="f-group"><label class="f-label">主密码</label><input type="password" id="v-pw" placeholder="输入主密码"></div>' +
      '<button class="btn btn-primary btn-block" id="v-unlock">解锁</button></div></div>';
    $("#v-pw").focus();
    const doUnlock = async () => {
      const btn = $("#v-unlock");
      const pw = $("#v-pw").value;
      if (!pw) { toast("请输入主密码", "error"); $("#v-pw").focus(); return; }
      btn.disabled = true; btn.textContent = "解锁中…";
      try {
        const ok = await App().UnlockVault(pw);
        if (!ok) {
          const c = $("#lock-card"); c.classList.remove("shake"); void c.offsetWidth; c.classList.add("shake");
          toast("主密码不正确", "error");
          btn.disabled = false; btn.textContent = "解锁";
          return;
        }
        await refreshVault(); renderVault();
      } catch (e) {
        toastErr(e);
        btn.disabled = false; btn.textContent = "解锁";
      }
    };
    $("#v-unlock").onclick = doUnlock;
    $("#v-pw").addEventListener("keydown", (e) => { if (e.key === "Enter") doUnlock(); });
    return;
  }

function credTabsHTML() {
  const cat = state.credCategory;
  const catCount = (k) => state.creds.filter((c) => (c.category || "website") === k).length;
  return '<div class="cat-tabs">' +
    '<button class="cat-tab' + (cat === "all" ? " active" : "") + '" data-cat="all">全部 ' + state.creds.length + '</button>' +
    CRED_CATEGORIES.map((c) => '<button class="cat-tab' + (cat === c.key ? " active" : "") + '" data-cat="' + c.key + '">' + c.label + ' ' + catCount(c.key) + '</button>').join("") +
    '</div>';
}
function credBodyHTML() {
  const q = state.credQuery.trim().toLowerCase();
  const cat = state.credCategory;
  const inCat = (c) => cat === "all" || (c.category || "website") === cat;
  const list = state.creds.filter((c) => inCat(c) && (!q || c.siteName.toLowerCase().includes(q) || c.username.toLowerCase().includes(q) || c.url.toLowerCase().includes(q)));
  let body;
  if (state.creds.length === 0) {
    body = '<div class="empty-state"><div class="es-icon">' + ICONS.key + '</div><h3>保险箱是空的</h3><p>把网站账号存进来：网站、账号、密码一起记好，<br>下次登录一键复制，不用再翻聊天记录找密码。</p><button class="btn btn-primary" id="cred-new2">' + ICONS.plus + '新增账号</button> <button class="btn" id="cred-import2">' + ICONS.upload + '导入账号</button></div>';
  } else if (list.length === 0) {
    body = '<div class="empty-state"><div class="es-icon">' + ICONS.search + '</div><h3>' + (q ? "没找到相关账号" : "「" + catLabel(cat) + "」下还没有账号") + '</h3><p>' + (q ? "换个关键词试试。" : "点右上角「新增账号」添加，或从其他分类切换过来。") + '</p></div>';
  } else {
    body = list.map((c) => {
      const first = (c.siteName || "?").trim().charAt(0).toUpperCase();
      const catKey = c.category || "website";
      const favHost = catKey === "bank" ? bankHost(c.siteName) : hostFromURL(c.url);
      const favImg = favHost ? '<img class="cred-fav" alt="" data-host="' + esc(favHost) + '">' : "";
      let lines;
      if (catKey === "bank") {
        const ex = parseExtra(c);
        const typeLabel = ex.cardType === "credit" ? "信用卡" : "储蓄卡";
        const brandLine = [ex.brand, typeLabel].filter(Boolean).join(" · ");
        const masked = ex.last4 ? "•••• •••• •••• " + ex.last4 : "••••";
        lines =
          '<div class="cred-line"><span class="k">持卡人</span><span class="v">' + esc(c.username || "—") + '</span>' +
          (c.username ? '<button class="icon-btn" data-act="copy-user" title="复制持卡人姓名">' + ICONS.copy + '</button>' : '') + '</div>' +
          '<div class="cred-line"><span class="k">卡号</span><span class="v mono" data-card>' + (c.hasPassword ? masked : "—") + '</span>' +
          (c.hasPassword ? '<button class="icon-btn" data-act="toggle-card" title="显示/隐藏卡号">' + ICONS.eye + '</button><button class="icon-btn" data-act="copy-card" title="复制卡号">' + ICONS.copy + '</button>' : '') + '</div>' +
          (brandLine ? '<div class="cred-line"><span class="k">类型</span><span class="v">' + esc(brandLine) + '</span></div>' : '') +
          (ex.cardType === "credit" && ex.expMonth ? '<div class="cred-line"><span class="k">有效期</span><span class="v mono">' + esc(ex.expMonth) + "/" + esc(ex.expYear) + '</span></div>' : '') +
          (ex.cardType === "credit" ? '<div class="cred-line"><span class="k">安全码</span><span class="v mono" data-cvv>' + (c.hasCvv ? "•••" : "—") + '</span>' +
            (c.hasCvv ? '<button class="icon-btn" data-act="toggle-cvv" title="显示/隐藏安全码">' + ICONS.eye + '</button><button class="icon-btn" data-act="copy-cvv" title="复制安全码">' + ICONS.copy + '</button>' : '') + '</div>' : '');
      } else if (catKey === "app") {
        lines =
          '<div class="cred-line"><span class="k">用户名</span><span class="v">' + esc(c.username || "—") + '</span>' +
          (c.username ? '<button class="icon-btn" data-act="copy-user" title="复制用户名">' + ICONS.copy + '</button>' : '') + '</div>' +
          '<div class="cred-line"><span class="k">密码</span><span class="v" data-pw>' + (c.hasPassword ? "••••••••" : "—") + '</span>' +
          (c.hasPassword ? '<button class="icon-btn" data-act="toggle-pw" title="显示/隐藏密码">' + ICONS.eye + '</button><button class="icon-btn" data-act="copy-pw" title="复制密码">' + ICONS.copy + '</button>' : '') + '</div>';
      } else {
        lines =
          '<div class="cred-line"><span class="k">账号</span><span class="v">' + esc(c.username || "—") + '</span>' +
          (c.username ? '<button class="icon-btn" data-act="copy-user" title="复制账号">' + ICONS.copy + '</button>' : '') + '</div>' +
          '<div class="cred-line"><span class="k">密码</span><span class="v" data-pw>' + (c.hasPassword ? "••••••••" : "—") + '</span>' +
          (c.hasPassword ? '<button class="icon-btn" data-act="toggle-pw" title="显示/隐藏密码">' + ICONS.eye + '</button><button class="icon-btn" data-act="copy-pw" title="复制密码">' + ICONS.copy + '</button>' : '') + '</div>';
      }
      return '<div class="card cred-card" data-id="' + c.id + '">' +
        '<div class="avatar" style="background:' + avatarColor(c.siteName) + '">' + esc(first) + favImg + '</div>' +
        '<div class="cred-main">' +
        '<div class="cred-site">' + esc(c.siteName) + '<span class="cat-chip">' + catLabel(c.category) + '</span>' +
        (catKey === "website" && c.url ? '<span class="cred-url" data-act="open" title="打开网站">' + esc(c.url) + ICONS.ext + '</span>' : '') + '</div>' +
        lines +
        (c.notes ? '<div class="cred-notes">' + esc(c.notes) + '</div>' : '') +
        '</div>' +
        '<div class="cred-actions"><button class="icon-btn" data-act="edit" title="编辑">' + ICONS.pencil + '</button>' +
        '<button class="icon-btn danger" data-act="del" title="删除">' + ICONS.trash + '</button></div></div>';
    }).join("");
  }
  return body;
}
function bindCredCards() {
  const nb = $("#cred-new2"); if (nb) nb.onclick = () => credEditor(null);
  const ib = $("#cred-import2"); if (ib) ib.onclick = importModal;
  wireFavicons();
  $$(".cred-card").forEach((card) => {
    const id = card.dataset.id;
    const cred = state.creds.find((c) => sid(c.id) === id);
    card.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-act]");
      if (!btn) return;
      const act = btn.dataset.act;
      try {
        if (act === "open") App().OpenURL(cred.url);
        else if (act === "copy-user") { App().CopyText(cred.username, false); toast("账号已复制", "success"); }
        else if (act === "copy-pw") { const pw = await App().GetPassword(id); App().CopyText(pw, true); toast("密码已复制，30 秒后自动清除剪贴板", "success"); }
        else if (act === "toggle-pw") {
          const span = card.querySelector("[data-pw]");
          if (span.dataset.shown) { span.textContent = "••••••••"; delete span.dataset.shown; btn.innerHTML = ICONS.eye; }
          else { span.textContent = await App().GetPassword(id); span.dataset.shown = "1"; btn.innerHTML = ICONS.eyeOff; }
        }
        else if (act === "copy-card") { const num = cardDigits(await App().GetPassword(id)); App().CopyText(num, true); toast("卡号已复制，30 秒后自动清除剪贴板", "success"); }
        else if (act === "toggle-card") {
          const span = card.querySelector("[data-card]");
          const ex = parseExtra(cred);
          if (span.dataset.shown) { span.textContent = ex.last4 ? "•••• •••• •••• " + ex.last4 : "••••"; delete span.dataset.shown; btn.innerHTML = ICONS.eye; }
          else { span.textContent = formatCardNumber(await App().GetPassword(id)); span.dataset.shown = "1"; btn.innerHTML = ICONS.eyeOff; }
        }
        else if (act === "copy-cvv") { const v = await App().GetCVV(id); App().CopyText(v, true); toast("安全码已复制，30 秒后自动清除剪贴板", "success"); }
        else if (act === "toggle-cvv") {
          const span = card.querySelector("[data-cvv]");
          if (span.dataset.shown) { span.textContent = "•••"; delete span.dataset.shown; btn.innerHTML = ICONS.eye; }
          else { span.textContent = await App().GetCVV(id); span.dataset.shown = "1"; btn.innerHTML = ICONS.eyeOff; }
        }
        else if (act === "edit") credEditor(cred);
        else if (act === "del") confirmModal("删除账号", "确定要删除「" + cred.siteName + "」的账号记录吗？删除后无法恢复。", "删除", async () => {
          try { await App().DeleteCred(id); await refreshVault(); renderVault(); toast("已删除", "success"); } catch (err) { toastErr(err); }
        });
      } catch (err) { toastErr(err); }
    });
  });
}
function updateCredBody() {
  const el = $("#cred-body");
  if (!el) { renderVault(); return; }
  el.innerHTML = credBodyHTML();
  bindCredCards();
}
function bindCredTabs() {
  $$(".cat-tab").forEach((t) => { t.onclick = () => {
    state.credCategory = t.dataset.cat;
    const tw = $("#cred-tabs-wrap");
    if (tw) { tw.innerHTML = credTabsHTML(); bindCredTabs(); }
    updateCredBody();
  }; });
}
  $("#view").innerHTML =
    '<div class="view-head"><div><div class="view-title">账号密码</div><div class="view-sub">共 ' + state.creds.length + ' 个账号 · 密码复制后 30 秒自动清除剪贴板</div></div>' +
    '<span class="head-spacer"></span>' +
    '<div class="search-box">' + ICONS.search + '<input type="text" id="cred-search" placeholder="搜索网站或账号…" value="' + esc(state.credQuery) + '"></div>' +
    '<button class="btn" id="cred-changemaster">修改主密码</button>' +
    '<button class="btn" id="cred-import">' + ICONS.upload + '导入</button>' +
    '<button class="btn" id="cred-lock">' + ICONS.lock + '锁定</button>' +
    '<button class="btn btn-primary" id="cred-new">' + ICONS.plus + '新增账号</button></div>' +
    '<div id="cred-tabs-wrap">' + credTabsHTML() + '</div>' +
    '<div id="cred-body">' + credBodyHTML() + '</div>';
  bindCredTabs();
  const inp = $("#cred-search");
  let composing = false;
  inp.addEventListener("compositionstart", () => { composing = true; });
  inp.addEventListener("compositionend", () => { composing = false; state.credQuery = inp.value; updateCredBody(); });
  inp.addEventListener("input", (e) => { if (composing || e.isComposing) return; state.credQuery = e.target.value; updateCredBody(); });
  $("#cred-new").onclick = () => credEditor(null);
  $("#cred-import").onclick = importModal;
  $("#cred-lock").onclick = async () => { await App().LockVault(); await refreshVault(); renderVault(); };
  $("#cred-changemaster").onclick = changeMasterModal;
  bindCredCards();
}
async function credEditor(cred) {
  const isNew = !cred;
  let pw = "", cvv = "";
  if (!isNew && cred.hasPassword) { try { pw = await App().GetPassword(cred.id); } catch (e) { toastErr(e); return; } }
  if (!isNew && cred.hasCvv) { try { cvv = await App().GetCVV(cred.id); } catch (e) { toastErr(e); return; } }
  const ex = parseExtra(cred);
  const draft = {
    category: cred ? (cred.category || "website") : (state.credCategory !== "all" ? state.credCategory : "website"),
    siteName: cred ? cred.siteName : "", url: cred ? cred.url : "",
    username: cred ? cred.username : "", password: pw, notes: cred ? cred.notes : "",
    cardType: ex.cardType === "credit" ? "credit" : "debit",
    brand: ex.brand || "银联", expMonth: ex.expMonth || "", expYear: ex.expYear || "", cvv: cvv,
  };
  let brandManual = !!ex.brand;

  function monthOptions(sel) {
    let s = '<option value="">月份</option>';
    for (let m = 1; m <= 12; m++) { const v = String(m).padStart(2, "0"); s += '<option value="' + v + '"' + (v === sel ? " selected" : "") + '>' + v + '</option>'; }
    return s;
  }
  function yearOptions(sel) {
    const now = new Date().getFullYear();
    let s = '<option value="">年份</option>';
    for (let y = now - 1; y <= now + 20; y++) { const v = String(y); s += '<option value="' + v + '"' + (v === sel ? " selected" : "") + '>' + v + '</option>'; }
    return s;
  }
  function brandOptions(sel) {
    return ["银联", "Visa", "Mastercard", "其他"].map((b) => '<option value="' + b + '"' + (b === sel ? " selected" : "") + '>' + b + '</option>').join("");
  }
  function bodyHTML() {
    const head = '<div class="f-group"><label class="f-label">分类</label><select id="ce-cat">' + catOptions(draft.category) + '</select></div>';
    const notes = '<div class="f-group"><label class="f-label">备注</label><textarea id="ce-notes" rows="3" placeholder="可选">' + esc(draft.notes) + '</textarea></div>';
    if (draft.category === "bank") {
      const creditFields = draft.cardType === "credit"
        ? '<div style="display:flex;gap:8px"><div class="f-group" style="flex:1"><label class="f-label">过期月份 *</label><select id="ce-expm">' + monthOptions(draft.expMonth) + '</select></div>' +
          '<div class="f-group" style="flex:1"><label class="f-label">过期年份 *</label><select id="ce-expy">' + yearOptions(draft.expYear) + '</select></div>' +
          '<div class="f-group" style="flex:1"><label class="f-label">安全码（CVV）*</label><input type="text" id="ce-cvv" class="mono" inputmode="numeric" maxlength="4" placeholder="卡背 3 位" value="' + esc(draft.cvv) + '"></div></div>'
        : '';
      return head +
        '<div class="f-group"><label class="f-label">卡片类型</label><select id="ce-cardtype">' +
        '<option value="debit"' + (draft.cardType === "debit" ? " selected" : "") + '>储蓄卡</option>' +
        '<option value="credit"' + (draft.cardType === "credit" ? " selected" : "") + '>信用卡</option></select></div>' +
        '<div class="f-group"><label class="f-label">持卡人姓名</label><input type="text" id="ce-user" placeholder="卡面上的姓名" value="' + esc(draft.username) + '"></div>' +
        '<div class="f-group"><label class="f-label">发卡行 *</label><input type="text" id="ce-site" placeholder="例如：中国工商银行、招商银行" value="' + esc(draft.siteName) + '"></div>' +
        '<div class="f-group"><label class="f-label">卡号 *</label><input type="text" id="ce-pw" class="mono" inputmode="numeric" placeholder="银行卡号" value="' + esc(formatCardNumber(draft.password)) + '"></div>' +
        '<div class="f-group"><label class="f-label">品牌</label><select id="ce-brand">' + brandOptions(draft.brand) + '</select></div>' +
        creditFields + notes;
    }
    if (draft.category === "app") {
      return head +
        '<div class="f-group"><label class="f-label">APP 名称 *</label><input type="text" id="ce-site" placeholder="例如：微信、支付宝、抖音" value="' + esc(draft.siteName) + '"></div>' +
        '<div class="f-group"><label class="f-label">用户名</label><input type="text" id="ce-user" placeholder="登录用的账号、邮箱或手机号" value="' + esc(draft.username) + '"></div>' +
        '<div class="f-group"><label class="f-label">密码</label><div style="display:flex;gap:8px"><input type="text" id="ce-pw" class="mono" placeholder="登录密码" value="' + esc(draft.password) + '"><button class="btn" id="ce-gen" style="flex:none">生成强密码</button></div></div>' +
        notes;
    }
    return head +
      '<div class="f-group"><label class="f-label">网站名称 *</label><input type="text" id="ce-site" placeholder="例如：GitHub、淘宝、公司邮箱" value="' + esc(draft.siteName) + '"></div>' +
      '<div class="f-group"><label class="f-label">网址</label><input type="text" id="ce-url" placeholder="例如：github.com" value="' + esc(draft.url) + '"></div>' +
      '<div class="f-group"><label class="f-label">账号 / 用户名</label><input type="text" id="ce-user" placeholder="登录用的账号、邮箱或手机号" value="' + esc(draft.username) + '"></div>' +
      '<div class="f-group"><label class="f-label">密码</label><div style="display:flex;gap:8px"><input type="text" id="ce-pw" class="mono" placeholder="登录密码" value="' + esc(draft.password) + '"><button class="btn" id="ce-gen" style="flex:none">生成强密码</button></div></div>' +
      notes;
  }
  function readDraft() {
    const g = (id) => { const el = $(id); return el ? el.value : undefined; };
    if (g("#ce-site") !== undefined) draft.siteName = g("#ce-site");
    if (g("#ce-url") !== undefined) draft.url = g("#ce-url");
    if (g("#ce-user") !== undefined) draft.username = g("#ce-user");
    if (g("#ce-pw") !== undefined) draft.password = draft.category === "bank" ? cardDigits(g("#ce-pw")) : g("#ce-pw");
    if (g("#ce-notes") !== undefined) draft.notes = g("#ce-notes");
    if (g("#ce-cardtype") !== undefined) draft.cardType = g("#ce-cardtype");
    if (g("#ce-brand") !== undefined) draft.brand = g("#ce-brand");
    if (g("#ce-expm") !== undefined) draft.expMonth = g("#ce-expm");
    if (g("#ce-expy") !== undefined) draft.expYear = g("#ce-expy");
    if (g("#ce-cvv") !== undefined) draft.cvv = g("#ce-cvv");
  }
  function bindBody() {
    $("#ce-cat").onchange = () => { readDraft(); draft.category = $("#ce-cat").value; renderBody(); };
    const ct = $("#ce-cardtype");
    if (ct) ct.onchange = () => { readDraft(); renderBody(); };
    const br = $("#ce-brand");
    if (br) br.onchange = () => { brandManual = true; };
    const pwIn = $("#ce-pw");
    if (pwIn && draft.category === "bank") {
      pwIn.addEventListener("input", () => {
        const pos = pwIn.selectionStart;
        const before = pwIn.value.slice(0, pos).replace(/\D/g, "").length;
        pwIn.value = formatCardNumber(pwIn.value);
        let seen = 0, np = pwIn.value.length;
        for (let i = 0; i < pwIn.value.length; i++) { if (/\d/.test(pwIn.value[i])) seen++; if (seen === before) { np = i + 1; break; } }
        pwIn.setSelectionRange(np, np);
        if (!brandManual) { const b = detectBrand(pwIn.value); if (b && br) br.value = b; }
      });
    }
    const gen = $("#ce-gen");
    if (gen) gen.onclick = async () => { $("#ce-pw").value = await App().GeneratePassword(); };
  }
  function renderBody() {
    $(".modal-body").innerHTML = bodyHTML();
    bindBody();
  }

  openModal(isNew ? "新增账号" : "编辑账号", bodyHTML(),
    (isNew ? '' : '<button class="btn btn-ghost-danger" id="ce-del">删除</button>') +
    '<span class="spacer"></span><button class="btn" id="ce-cancel">取消</button><button class="btn btn-primary" id="ce-save">保存</button>');
  bindBody();
  $("#ce-site").focus();
  $("#ce-cancel").onclick = closeModal;
  if (!isNew) $("#ce-del").onclick = () => confirmModal("删除账号", "确定要删除「" + cred.siteName + "」的账号记录吗？删除后无法恢复。", "删除", async () => {
    try { await App().DeleteCred(cred.id); await refreshVault(); renderVault(); toast("已删除", "success"); } catch (e) { toastErr(e); }
  });
  $("#ce-save").onclick = async () => {
    readDraft();
    try {
      const id = cred ? cred.id : "";
      if (draft.category === "bank") {
        if (!draft.siteName.trim()) { toast("请填写发卡行", "error"); return; }
        const digits = cardDigits(draft.password);
        if (digits.length < 12 || digits.length > 19) { toast("卡号应为 12–19 位数字", "error"); return; }
        const credit = draft.cardType === "credit";
        if (credit) {
          if (!draft.expMonth || !draft.expYear) { toast("请选择信用卡的过期月份和年份", "error"); return; }
          if (!/^\d{3,4}$/.test(cardDigits(draft.cvv))) { toast("安全码应为 3–4 位数字", "error"); return; }
        }
        const extra = JSON.stringify({
          cardType: draft.cardType, brand: draft.brand,
          expMonth: credit ? draft.expMonth : "", expYear: credit ? draft.expYear : "",
          last4: cardLast4(digits),
        });
        await App().SaveCred(id, draft.siteName.trim(), "", draft.username.trim(), digits, draft.notes, "bank", extra, credit ? cardDigits(draft.cvv) : "");
      } else if (draft.category === "app") {
        if (!draft.siteName.trim()) { toast("请填写 APP 名称", "error"); return; }
        await App().SaveCred(id, draft.siteName.trim(), "", draft.username.trim(), draft.password, draft.notes, "app", "", "");
      } else {
        if (!draft.siteName.trim()) { toast("请填写网站名称", "error"); return; }
        await App().SaveCred(id, draft.siteName.trim(), draft.url.trim(), draft.username.trim(), draft.password, draft.notes, "website", "", "");
      }
      closeModal(); await refreshVault(); renderVault(); toast("已保存", "success");
    } catch (e) { toastErr(e); }
  };
}
function changeMasterModal() {
  openModal("修改主密码",
    '<div class="f-group"><label class="f-label">当前主密码</label><input type="password" id="cm-old"></div>' +
    '<div class="f-group"><label class="f-label">新主密码（至少 6 位）</label><input type="password" id="cm-new1"></div>' +
    '<div class="f-group"><label class="f-label">再输入一次新主密码</label><input type="password" id="cm-new2"></div>' +
    '<div class="f-hint">修改后，所有已保存的密码会用新主密码重新加密。</div>',
    '<span class="spacer"></span><button class="btn" id="cm-cancel">取消</button><button class="btn btn-primary" id="cm-save">确认修改</button>');
  $("#cm-old").focus();
  $("#cm-cancel").onclick = closeModal;
  $("#cm-save").onclick = async () => {
    if ($("#cm-new1").value !== $("#cm-new2").value) { toast("两次输入的新主密码不一致", "error"); return; }
    try { await App().ChangeMaster($("#cm-old").value, $("#cm-new1").value); closeModal(); toast("主密码已修改", "success"); } catch (e) { toastErr(e); }
  };
}

// === favicon helpers start ===
function hostFromURL(u) {
  if (!u) return "";
  let s = String(u).trim();
  if (!s) return "";
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) s = "https://" + s;
  try {
    const host = new URL(s).hostname.toLowerCase().replace(/\.$/, "");
    if (!host || host === "localhost" || !host.includes(".")) return "";
    return host;
  } catch (e) { return ""; }
}

function faviconCandidates(host) {
  const out = [
    "https://" + host + "/favicon.ico",
    "https://" + host + "/apple-touch-icon.png",
  ];
  const labels = host.split(".");
  if (labels.length >= 3) out.push("https://" + labels.slice(1).join(".") + "/favicon.ico");
  out.push("https://icons.duckduckgo.com/ip3/" + encodeURIComponent(host) + ".ico");
  return out;
}

// Try the app's own resolver first (desktop binding / server endpoint,
// both fetch with browser-like headers); fall back to direct <img>
// candidates, then the letter avatar behind the <img>. DuckDuckGo
// serves a 48x48 placeholder PNG (with a 404 status that browsers may
// still render) for domains it has no icon for — treat that size as
// "no icon" on the DDG step.
function wireFavicons() {
  $$("img.cred-fav[data-host]").forEach((img) => {
    if (img.dataset.wired) return;
    img.dataset.wired = "1";
    const host = img.dataset.host;
    const cands = faviconCandidates(host);
    let i = 0;
    const next = () => {
      if (i >= cands.length) { img.remove(); return; }
      img.src = cands[i++];
    };
    img.onerror = next;
    img.onload = () => {
      const isDDG = img.src.indexOf("icons.duckduckgo.com") >= 0;
      if (isDDG && img.naturalWidth === 48 && img.naturalHeight === 48) { next(); return; }
      img.classList.add("loaded");
    };
    if (IS_WAILS) {
      App().Favicon(host).then((d) => { if (d) img.src = d; else next(); }).catch(next);
    } else {
      img.src = "/api/favicon?host=" + encodeURIComponent(host);
    }
  });
}
// === favicon helpers end ===

// === offset helpers start ===
// Reminder offsets are seconds before the expiry moment (00:00 on the
// expiry date). Stored tokens: plain integer = days (legacy), otherwise
// d/h/m/s components like "2d3h30m".
function parseOffsetToken(tok) {
  tok = String(tok || "").trim();
  if (!tok) return null;
  if (/^\d+$/.test(tok)) return parseInt(tok, 10) * 86400;
  const m = tok.match(/^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/);
  if (!m || (!m[1] && !m[2] && !m[3] && !m[4])) return null;
  return (parseInt(m[1] || "0", 10) * 86400) + (parseInt(m[2] || "0", 10) * 3600) + (parseInt(m[3] || "0", 10) * 60) + parseInt(m[4] || "0", 10);
}
function parseOffsets(s) {
  const out = [];
  for (const p of String(s || "").split(",")) {
    const v = parseOffsetToken(p);
    if (v !== null && !out.includes(v)) out.push(v);
  }
  if (out.length === 0) return [7 * 86400, 3 * 86400, 86400];
  return out.sort((a, b) => b - a);
}
function formatOffsetToken(sec) {
  if (sec % 86400 === 0) return String(sec / 86400);
  const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60;
  let out = "";
  if (d) out += d + "d";
  if (h) out += h + "h";
  if (m) out += m + "m";
  if (s || !out) out += s + "s";
  return out;
}
function formatOffsetLabel(sec) {
  if (sec === 0) return "到期当天";
  if (sec % 86400 === 0) return "提前 " + (sec / 86400) + " 天";
  const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60), s = sec % 60;
  let out = "提前 ";
  if (d) out += d + "天";
  if (h) out += h + "时";
  if (m) out += m + "分";
  if (s) out += s + "秒";
  return out;
}
// Absolute reminder tokens look like "@2027-05-06T12:30:00" (local time).
function isAbsToken(tok) { return /^@\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(String(tok || "")); }
function formatAbsLabel(tok) {
  const t = String(tok).slice(1); // 2027-05-06T12:30:00
  const date = t.slice(0, 10), time = t.slice(11);
  return "提醒 " + date + " " + (time.endsWith(":00") ? time.slice(0, 5) : time);
}
function periodLabel(m) {
  m = m || 12;
  if (m === 1) return "一个月";
  if (m === 3) return "三个月";
  if (m === 6) return "半年";
  if (m === 12) return "一年";
  if (m === 24) return "两年";
  if (m === 36) return "三年";
  if (m === 60) return "五年";
  return m + " 个月";
}
// Mirrors model.NextExpiry: advance by the period until after today.
function nextExpiryJS(expiryStr, months) {
  months = months || 12;
  const add = (y, mo, d) => {
    const total = (mo - 1) + months;
    const ny = y + Math.floor(total / 12), nm = (total % 12) + 1;
    const last = new Date(ny, nm, 0).getDate();
    return [ny, nm, Math.min(d, last)];
  };
  let [y, mo, d] = expiryStr.split("-").map(Number);
  const now = new Date();
  const today = [now.getFullYear(), now.getMonth() + 1, now.getDate()];
  const after = (a, b) => a[0] > b[0] || (a[0] === b[0] && (a[1] > b[1] || (a[1] === b[1] && a[2] > b[2])));
  let cur = add(y, mo, d);
  while (!after(cur, today)) cur = add(cur[0], cur[1], cur[2]);
  const p = (n) => String(n).padStart(2, "0");
  return cur[0] + "-" + p(cur[1]) + "-" + p(cur[2]);
}
function parseRemindTokens(s) {
  const offsets = [], absolutes = [];
  for (const p of String(s || "").split(",")) {
    const tok = p.trim();
    if (!tok) continue;
    if (isAbsToken(tok)) { if (!absolutes.includes(tok)) absolutes.push(tok); continue; }
    const v = parseOffsetToken(tok);
    if (v !== null && !offsets.includes(v)) offsets.push(v);
  }
  offsets.sort((a, b) => b - a);
  absolutes.sort();
  return { offsets, absolutes };
}
// === offset helpers end ===

// === card helpers start ===
function cardDigits(s) { return String(s || "").replace(/\D/g, ""); }
function formatCardNumber(s) { return cardDigits(s).replace(/(\d{4})(?=\d)/g, "$1 "); }
function detectBrand(s) {
  const d = cardDigits(s);
  if (/^62/.test(d)) return "银联";
  if (/^4/.test(d)) return "Visa";
  if (/^(5[1-5]|2[2-7])/.test(d)) return "Mastercard";
  return "";
}
function cardLast4(s) { const d = cardDigits(s); return d.length >= 4 ? d.slice(-4) : d; }
function parseExtra(c) {
  try { const o = JSON.parse((c && c.extra) || "{}"); return o && typeof o === "object" ? o : {}; }
  catch (e) { return {}; }
}
const BANK_DOMAINS = [
  ["工商银行", "icbc.com.cn"], ["建设银行", "ccb.com"], ["农业银行", "abchina.com"],
  ["中国银行", "boc.cn"], ["交通银行", "bankcomm.com"], ["招商银行", "cmbchina.com"],
  ["邮政储蓄", "psbc.com"], ["兴业银行", "cib.com.cn"], ["浦发银行", "spdb.com.cn"],
  ["民生银行", "cmbc.com.cn"], ["中信银行", "citicbank.com"], ["光大银行", "cebbank.com"],
  ["平安银行", "bank.pingan.com"], ["华夏银行", "hxb.com.cn"], ["广发银行", "cgbchina.com.cn"],
  ["宁波银行", "nbcb.com.cn"], ["江苏银行", "jsbchina.cn"], ["北京银行", "bankofbeijing.com.cn"],
  ["上海银行", "bosc.cn"], ["恒丰银行", "hfbank.com.cn"], ["渤海银行", "cbhb.com.cn"],
  ["浙商银行", "czbank.com"], ["南京银行", "njcb.com.cn"], ["杭州银行", "hzbank.com.cn"],
  ["徽商银行", "hsbank.com.cn"], ["网商银行", "mybank.cn"], ["微众银行", "webank.com"],
];
function bankHost(name) {
  const n = String(name || "");
  for (const pair of BANK_DOMAINS) { if (n.includes(pair[0])) return pair[1]; }
  return "";
}
// === card helpers end ===

// ---------- import (Bitwarden / Vaultwarden export) ----------
// === import parser start ===
function parseCSVRows(text) {
  const rows = [];
  let row = [], field = "", inQ = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQ) {
      if (ch === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; } else inQ = false;
      } else field += ch;
    } else if (ch === '"') inQ = true;
    else if (ch === ",") { row.push(field); field = ""; }
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.length > 1 || row[0] !== "") rows.push(row);
      row = [];
    } else field += ch;
  }
  if (field !== "" || row.length) { row.push(field); rows.push(row); }
  return rows;
}

function importNotesLines(parts) {
  return parts.filter((p) => p !== null && p !== undefined && String(p).trim() !== "").join("\n");
}

function parseBitwardenJSON(text) {
  let data;
  try { data = JSON.parse(text); } catch (e) { throw new Error("JSON 解析失败"); }
  if (data.encrypted) throw new Error("这是加密导出的文件，小管家读不了。请在 Vaultwarden 导出时选择不加密的 JSON（或 CSV），导入完成后把导出文件删掉。");
  if (!Array.isArray(data.items)) throw new Error("没认出这个文件：里面没有 items，请确认是 Vaultwarden/Bitwarden 导出的 JSON。");
  const folders = {};
  (data.folders || []).forEach((f) => { folders[f.id] = f.name; });
  const creds = [], memos = [];
  let totpCount = 0;
  for (const it of data.items) {
    const name = (it.name || "未命名").trim();
    const folder = it.folderId && folders[it.folderId] ? "文件夹：" + folders[it.folderId] : "";
    const fieldLines = (it.fields || []).filter((f) => f.type !== 3 && f.value).map((f) => (f.name || "字段") + "：" + f.value);
    if (it.type === 2) {
      memos.push({ title: name, content: importNotesLines([it.notes, folder, ...fieldLines]) });
    } else if (it.type === 3 && it.card) {
      const c = it.card;
      const exp = [c.expMonth, c.expYear].filter(Boolean).join("/");
      creds.push({
        siteName: name, url: "", username: c.cardholderName || "", password: c.number || "",
        notes: importNotesLines([c.brand ? "卡组织：" + c.brand : "", exp ? "有效期：" + exp : "", c.code ? "CVV：" + c.code : "", it.notes, folder, ...fieldLines]),
      });
    } else if (it.type === 4 && it.identity) {
      const d = it.identity;
      const pairs = [["姓名", [d.firstName, d.middleName, d.lastName].filter(Boolean).join(" ")], ["用户名", d.username], ["邮箱", d.email], ["电话", d.phone], ["公司", d.company], ["地址", [d.address1, d.address2, d.address3, d.city, d.state, d.postalCode, d.country].filter(Boolean).join(" ")], ["证件号", d.ssn], ["护照", d.passportNumber], ["驾照", d.licenseNumber]];
      creds.push({
        siteName: name, url: "", username: d.username || d.email || "", password: "",
        notes: importNotesLines([...pairs.filter((p) => p[1]).map((p) => p[0] + "：" + p[1]), it.notes, folder, ...fieldLines]),
      });
    } else {
      const login = it.login || {};
      const uris = (login.uris || []).map((u) => u.uri).filter(Boolean);
      if (login.totp) totpCount++;
      creds.push({
        siteName: name, url: uris[0] || "", username: login.username || "", password: login.password || "",
        notes: importNotesLines([it.notes, uris.length > 1 ? "其他网址：" + uris.slice(1).join("、") : "", login.totp ? "TOTP 密钥：" + login.totp : "", folder, ...fieldLines]),
      });
    }
  }
  return { creds, memos, totpCount };
}

function parseBitwardenCSV(text) {
  const rows = parseCSVRows(text);
  if (rows.length < 2) throw new Error("CSV 里没有数据行。");
  const head = rows[0].map((h) => h.trim().toLowerCase());
  const idx = (n) => head.indexOf(n);
  if (idx("name") < 0 || idx("type") < 0) throw new Error("没认出这个 CSV：缺少 name/type 列，请确认是 Vaultwarden/Bitwarden 导出的 CSV。");
  const creds = [], memos = [];
  let totpCount = 0;
  for (let r = 1; r < rows.length; r++) {
    const row = rows[r];
    const get = (n) => { const i = idx(n); return i >= 0 && row[i] !== undefined ? row[i] : ""; };
    const name = (get("name") || "未命名").trim();
    const folder = get("folder") ? "文件夹：" + get("folder") : "";
    const fieldLines = get("fields") ? get("fields").split("\n").map((s) => s.trim()).filter(Boolean) : [];
    if (get("type") === "note") {
      memos.push({ title: name, content: importNotesLines([get("notes"), folder, ...fieldLines]) });
    } else {
      if (get("login_totp")) totpCount++;
      creds.push({
        siteName: name, url: get("login_uri"), username: get("login_username"), password: get("login_password"),
        notes: importNotesLines([get("notes"), get("login_totp") ? "TOTP 密钥：" + get("login_totp") : "", folder, ...fieldLines]),
      });
    }
  }
  return { creds, memos, totpCount };
}

function parseImportFile(text) {
  const t = text.replace(/^\uFEFF/, "").trim();
  if (t.startsWith("{")) return parseBitwardenJSON(t);
  return parseBitwardenCSV(t);
}
// === import parser end ===

function importModal() {
  openModal("导入账号",
    '<p class="f-hint">支持 Vaultwarden / Bitwarden 导出的 <b>JSON</b> 或 <b>CSV</b> 文件。登录项会导入为账号，安全笔记导入为备忘录，银行卡和身份信息导入为账号（细节写进备注）。<b>导入的账号统一进入「网站信息」分类。</b>与已有账号（网站+账号+网址相同）重复的会自动跳过。</p>' +
    '<div class="lock-warn">两点提醒：① 导出文件里是明文密码，导入完成后请立刻删掉导出文件。② 小管家只加密密码栏，备注栏不加密——TOTP 密钥、CVV 和自定义字段会写进备注，介意的话导入后删掉备注里那几行。</div>' +
    '<div class="f-group"><label class="f-label">选择导出文件</label><input type="file" id="imp-file" accept=".json,.csv,.txt"></div>' +
    '<div id="imp-preview" class="f-hint"></div>',
    '<button class="btn" id="imp-cancel">取消</button><button class="btn btn-primary" id="imp-go" disabled>开始导入</button>');
  $("#imp-cancel").onclick = closeModal;
  let parsed = null;
  $("#imp-file").addEventListener("change", (e) => {
    const f = e.target.files[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        parsed = parseImportFile(String(reader.result));
        const dup = countImportDuplicates(parsed);
        $("#imp-preview").innerHTML = "已解析：账号 <b>" + parsed.creds.length + "</b> 条、备忘录 <b>" + parsed.memos.length + "</b> 条" +
          (parsed.totpCount ? "，其中 " + parsed.totpCount + " 条带 TOTP 密钥（会写进备注）" : "") +
          (dup ? "；有 " + dup + " 条与已有数据重复，导入时跳过" : "") + "。确认无误后点「开始导入」。";
        $("#imp-go").disabled = false;
      } catch (err) {
        parsed = null;
        $("#imp-preview").innerHTML = "";
        $("#imp-go").disabled = true;
        toastErr(err);
      }
    };
    reader.onerror = () => toast("文件读取失败", "error");
    reader.readAsText(f);
  });
  $("#imp-go").onclick = async () => {
    if (!parsed) return;
    const goBtn = $("#imp-go"), cancelBtn = $("#imp-cancel");
    goBtn.disabled = true; cancelBtn.disabled = true;
    const total = parsed.creds.length + parsed.memos.length;
    let done = 0, okCreds = 0, okMemos = 0, skipped = 0, failed = 0;
    const credKeys = new Set(state.creds.map(credKey));
    const memoKeys = new Set(state.memos.map((m) => m.title + "\n" + m.content));
    const progress = () => { $("#imp-preview").textContent = "正在导入… " + done + " / " + total; };
    progress();
    for (const c of parsed.creds) {
      done++;
      if (credKeys.has(credKey(c))) { skipped++; progress(); continue; }
      try {
        await App().SaveCred("", c.siteName, c.url, c.username, c.password, c.notes, "website", "", "");
        okCreds++; credKeys.add(credKey(c));
      } catch (e) { failed++; }
      progress();
    }
    for (const m of parsed.memos) {
      done++;
      if (memoKeys.has(m.title + "\n" + m.content)) { skipped++; progress(); continue; }
      try {
        await App().SaveMemo("", m.title, m.content);
        okMemos++;
      } catch (e) { failed++; }
      progress();
    }
    await loadAllData();
    closeModal();
    renderVault();
    toast("导入完成：账号 " + okCreds + " 条、备忘录 " + okMemos + " 条" + (skipped ? "，跳过重复 " + skipped + " 条" : "") + (failed ? "，失败 " + failed + " 条" : "") + "。记得删掉导出文件。", failed ? "error" : "success");
  };
}

function credKey(c) {
  return (c.siteName || "").trim().toLowerCase() + "|" + (c.username || "").trim().toLowerCase() + "|" + (c.url || "").trim().toLowerCase();
}

function countImportDuplicates(parsed) {
  const credKeys = new Set(state.creds.map(credKey));
  const memoKeys = new Set(state.memos.map((m) => m.title + "\n" + m.content));
  let n = 0;
  parsed.creds.forEach((c) => { if (credKeys.has(credKey(c))) n++; });
  parsed.memos.forEach((m) => { if (memoKeys.has(m.title + "\n" + m.content)) n++; });
  return n;
}

// ---------- subscriptions ----------
async function refreshSubs() {
  state.subs = (await App().ListSubs()) || [];
  updateSubBadge();
}
function daysBadge(s) {
  if (s.daysLeft < 0) return '<span class="badge danger">已过期 ' + (-s.daysLeft) + ' 天</span>';
  if (s.daysLeft === 0) return '<span class="badge danger">今天到期</span>';
  if (s.daysLeft <= 7) return '<span class="badge warn">还剩 ' + s.daysLeft + ' 天</span>';
  return '<span class="badge ok">还剩 ' + s.daysLeft + ' 天</span>';
}
function subStatus(s) { return s.daysLeft < 0 || s.daysLeft === 0 ? "danger" : (s.daysLeft <= 7 ? "warn" : "ok"); }
function renderSubs() {
  const total = state.subs.length;
  const soon = state.subs.filter((s) => s.daysLeft >= 0 && s.daysLeft <= 7).length;
  const expired = state.subs.filter((s) => s.daysLeft < 0).length;
  const sorted = [...state.subs].sort((a, b) => a.daysLeft - b.daysLeft);
  let body;
  if (total === 0) {
    body = '<div class="empty-state"><div class="es-icon">' + ICONS.bell + '</div><h3>还没有订阅提醒</h3><p>把会员、域名、服务器、证书的到期日记进来，<br>到期前自动发邮件和微信提醒你续费。</p><button class="btn btn-primary" id="sub-new2">' + ICONS.plus + '新增订阅</button></div>';
  } else {
    body = sorted.map((s) => {
      const rt = parseRemindTokens(s.remindDays);
      const chips = rt.offsets.map((sec) => '<span class="chip static">' + esc(formatOffsetLabel(sec)) + '</span>').join("") +
        rt.absolutes.map((tok) => '<span class="chip static">' + esc(formatAbsLabel(tok)) + '</span>').join("");
      const host = hostFromURL(s.url);
      const avatar = '<div class="avatar" style="background:' + avatarColor(s.name) + '">' + esc((s.name || "?").slice(0, 1).toUpperCase()) +
        (host ? '<img class="cred-fav" alt="" data-host="' + esc(host) + '">' : "") + '</div>';
      const credLines =
        (s.username ? '<div class="cred-line"><span class="k">用户名</span><span class="v">' + esc(s.username) + '</span><button class="icon-btn" data-act="copy-user" title="复制用户名">' + ICONS.copy + '</button></div>' : '') +
        (s.hasPassword ? '<div class="cred-line"><span class="k">密码</span><span class="v" data-pw>••••••••</span><button class="icon-btn" data-act="toggle-pw" title="显示/隐藏">' + ICONS.eye + '</button><button class="icon-btn" data-act="copy-pw" title="复制密码">' + ICONS.copy + '</button></div>' : '');
      return '<div class="card sub-card" data-id="' + s.id + '"><div class="sub-bar ' + subStatus(s) + '"></div>' +
        '<div class="sub-avatar">' + avatar + '</div>' +
        '<div class="sub-body"><div class="sub-top"><span class="sub-name">' + esc(s.name) + '</span>' + daysBadge(s) +
        (s.autoRenew ? '<span class="badge plain">自动续费</span>' : '') + '</div>' +
        '<div class="sub-meta"><span>到期日 <b>' + esc(s.expiry) + '</b></span>' +
        (s.price ? '<span>价格 <b>' + esc(s.price) + '</b></span>' : '') +
        (s.url ? '<span class="sub-url"><a href="' + esc(s.url) + '" target="_blank" rel="noopener noreferrer">' + esc(host || s.url) + '</a></span>' : '') + '</div>' +
        credLines +
        (chips ? '<div class="sub-chips">' + chips + '</div>' : '') +
        (s.notes ? '<div class="sub-notes">' + esc(s.notes) + '</div>' : '') +
        '</div><div class="sub-actions"><button class="btn btn-sm" data-act="renew" title="续费后点这里，到期日按周期顺延">已续费 · 顺延' + esc(periodLabel(s.periodMonths)) + '</button>' +
        '<button class="icon-btn" data-act="edit" title="编辑">' + ICONS.pencil + '</button>' +
        '<button class="icon-btn danger" data-act="del" title="删除">' + ICONS.trash + '</button></div></div>';
    }).join("");
  }
  $("#view").innerHTML =
    '<div class="view-head"><div><div class="view-title">订阅提醒</div><div class="view-sub">到期前通过邮件和微信提醒你</div></div>' +
    '<span class="head-spacer"></span>' +
    '<button class="btn" id="sub-check">' + ICONS.refresh + '立即检查提醒</button>' +
    '<button class="btn btn-primary" id="sub-new">' + ICONS.plus + '新增订阅</button></div>' +
    '<div class="stat-row">' +
    '<div class="card stat-card"><div class="stat-num">' + total + '</div><div class="stat-label">订阅总数</div></div>' +
    '<div class="card stat-card warn"><div class="stat-num">' + soon + '</div><div class="stat-label">7 天内到期</div></div>' +
    '<div class="card stat-card danger"><div class="stat-num">' + expired + '</div><div class="stat-label">已经过期</div></div></div>' + body;

  $("#sub-new").onclick = () => subEditor(null);
  const nb = $("#sub-new2"); if (nb) nb.onclick = () => subEditor(null);
  $("#sub-check").onclick = async (e) => {
    const btn = e.currentTarget; btn.disabled = true;
    try { const msg = await App().CheckReminders(); toast(msg, "success"); await refreshSubs(); renderSubs(); }
    catch (err) { toastErr(err); } finally { btn.disabled = false; }
  };
  wireFavicons();
  $$(".sub-card").forEach((card) => {
    const id = card.dataset.id;
    const sub = state.subs.find((s) => sid(s.id) === id);
    card.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-act]");
      if (!btn) return;
      const act = btn.dataset.act;
      try {
        if (act === "edit") subEditor(sub);
        else if (act === "renew") {
          const next = nextExpiryJS(sub.expiry, sub.periodMonths || 12);
          confirmModal("续费顺延", "「" + sub.name + "」的到期日将从 " + sub.expiry + " 顺延到 " + next + "（周期 " + periodLabel(sub.periodMonths) + "），提醒会按新日期重新计算。", "确认顺延", async () => {
            try {
              const got = await App().RenewSub(id);
              await refreshSubs(); renderSubs();
              toast("已顺延，到期日 " + (got || next), "success");
            } catch (err) { toastErr(err); }
          });
        }
        else if (act === "del") confirmModal("删除订阅", "确定要删除订阅「" + sub.name + "」吗？删除后将不再提醒。", "删除", async () => {
          try { await App().DeleteSub(id); await refreshSubs(); renderSubs(); toast("已删除", "success"); } catch (err) { toastErr(err); }
        });
        else if (act === "copy-user") { await copyText(sub.username); toast("用户名已复制", "success"); }
        else if (act === "copy-pw") {
          const pw = await App().GetSubPassword(id);
          await copyText(pw); toast("密码已复制（30 秒后自动清除）", "success");
        } else if (act === "toggle-pw") {
          const v = card.querySelector("[data-pw]");
          if (v.dataset.shown) { v.textContent = "••••••••"; delete v.dataset.shown; btn.innerHTML = ICONS.eye; }
          else { v.textContent = await App().GetSubPassword(id); v.dataset.shown = "1"; btn.innerHTML = ICONS.eyeOff; }
        }
      } catch (err) { toastErr(err); }
    });
  });
}
function subEditor(sub) {
  const isNew = !sub;
  const presets = [30, 14, 7, 3, 1, 0].map((d) => d * 86400);
  const initTokens = parseRemindTokens(sub ? sub.remindDays : "7,3,1");
  const chosenOff = new Set(initTokens.offsets);
  const chosenAbs = new Set(initTokens.absolutes);
  const today = new Date(); const defExpiry = new Date(today.getTime() + 30 * 864e5).toISOString().slice(0, 10);
  openModal(isNew ? "新增订阅" : "编辑订阅",
    '<div class="f-group"><label class="f-label">名称 *</label><input type="text" id="se-name" placeholder="例如：东京 VPS、域名 example.com、视频会员" value="' + esc(sub ? sub.name : "") + '"></div>' +
    '<div class="f-group"><label class="f-label">订阅地址（网站地址，可选）</label><input type="text" id="se-url" placeholder="例如：https://example.com，填了会自动显示该网站的图标" value="' + esc(sub ? sub.url || "" : "") + '"></div>' +
    '<div class="f-row"><div class="f-group"><label class="f-label">用户名（可选）</label><input type="text" id="se-user" placeholder="登录该服务的账号" value="' + esc(sub ? sub.username || "" : "") + '"></div>' +
    '<div class="f-group"><label class="f-label">密码（可选）</label><div class="pw-wrap"><input type="text" id="se-pw" placeholder="登录该服务的密码" autocomplete="off"><button class="btn btn-sm" id="se-gen">生成</button></div>' +
    '<div class="f-hint" id="se-pw-hint">密码会用主密码加密保存，和账号密码一样安全。</div></div></div>' +
    '<div class="f-row"><div class="f-group"><label class="f-label">到期日期 *</label><input type="date" id="se-expiry" value="' + esc(sub ? sub.expiry : defExpiry) + '"></div>' +
    '<div class="f-group"><label class="f-label">订阅周期</label><select id="se-period">' +
    [[1, "一个月"], [3, "三个月"], [6, "半年"], [12, "一年"], [24, "两年"], [36, "三年"], [60, "五年"]].map(([v, l]) =>
      '<option value="' + v + '"' + ((sub ? (sub.periodMonths || 12) : 12) === v ? " selected" : "") + '>' + l + '</option>').join("") +
    '</select><div class="f-hint">续费后点「已续费顺延」，到期日按周期往后推。</div></div></div>' +
    '<div class="f-group"><label class="f-label">价格（可选）</label><input type="text" id="se-price" placeholder="例如：€14.97/年" value="' + esc(sub ? sub.price : "") + '"></div>' +
    '<div class="f-group"><label class="f-label">提醒时间（可多选）</label><div id="se-chips" style="display:flex;gap:7px;flex-wrap:wrap"></div>' +
    '<div style="display:flex;gap:6px;margin-top:9px;align-items:center;flex-wrap:wrap"><span class="f-hint" style="margin:0">自定义提醒</span>' +
    '<input type="datetime-local" id="se-abs" step="1" style="width:210px">' +
    '<button class="btn btn-sm" id="se-addcustom">添加</button></div>' +
    '<div class="f-hint">上面的标签是按到期日提前提醒；自定义提醒可以指定具体哪一天几点几分几秒提醒你。</div></div>' +
    '<div class="switch-row"><div class="sw-text"><div class="sw-title">自动续费</div><div class="sw-sub">已开启自动扣费的订阅可以标记一下</div></div><label class="switch"><input type="checkbox" id="se-auto"' + (sub && sub.autoRenew ? " checked" : "") + '><span class="track"></span></label></div>' +
    '<div class="f-group"><label class="f-label">备注</label><textarea id="se-notes" rows="2" placeholder="续费链接、注意事项等（可选）">' + esc(sub ? sub.notes : "") + '</textarea></div>',
    (isNew ? '' : '<button class="btn btn-ghost-danger" id="se-del">删除</button>') +
    '<span class="spacer"></span><button class="btn" id="se-cancel">取消</button><button class="btn btn-primary" id="se-save">保存</button>');
  const renderChips = () => {
    const offs = Array.from(new Set([...presets, ...chosenOff])).sort((a, b) => b - a);
    const abs = Array.from(chosenAbs).sort();
    $("#se-chips").innerHTML =
      offs.map((sec) => {
        const on = chosenOff.has(sec);
        const custom = !presets.includes(sec);
        return '<span class="chip' + (on ? " on" : "") + '" data-sec="' + sec + '">' + esc(formatOffsetLabel(sec)) + (custom ? '<span class="chip-x" data-remove-off="' + sec + '">×</span>' : '') + '</span>';
      }).join("") +
      abs.map((tok) => '<span class="chip on" data-abs="' + esc(tok) + '">' + esc(formatAbsLabel(tok)) + '<span class="chip-x" data-remove-abs="' + esc(tok) + '">×</span></span>').join("");
    $$("#se-chips .chip").forEach((chip) => {
      chip.onclick = (e) => {
        const rmOff = e.target.closest("[data-remove-off]");
        const rmAbs = e.target.closest("[data-remove-abs]");
        if (rmOff) { chosenOff.delete(Number(rmOff.dataset.removeOff)); renderChips(); return; }
        if (rmAbs) { chosenAbs.delete(rmAbs.dataset.removeAbs); renderChips(); return; }
        if (chip.dataset.sec !== undefined) {
          const sec = Number(chip.dataset.sec);
          if (chosenOff.has(sec)) chosenOff.delete(sec); else chosenOff.add(sec);
          renderChips();
        }
      };
    });
  };
  renderChips();
  $("#se-gen").onclick = () => { $("#se-pw").value = genPassword(16); };
  // Fill the saved password when the vault is unlocked; while locked the
  // field is disabled and the stored password is preserved on save.
  (async () => {
    try {
      const st = await App().VaultStatus();
      if (!st.unlocked) {
        $("#se-pw").disabled = true;
        $("#se-gen").disabled = true;
        $("#se-pw-hint").textContent = "保险箱锁定中：先到「账号密码」解锁，才能查看或修改订阅密码（不解锁也可以改其他内容，已存的密码不会丢）。";
        return;
      }
      if (sub && sub.hasPassword) $("#se-pw").value = await App().GetSubPassword(sub.id);
    } catch { /* vault status unavailable; leave field enabled */ }
  })();
  $("#se-addcustom").onclick = () => {
    const v = $("#se-abs").value; // "2027-05-06T12:30:00" (seconds may be omitted)
    if (!v) { toast("请先选择提醒的日期和时间", "error"); return; }
    const tok = "@" + (v.length === 16 ? v + ":00" : v);
    if (!isAbsToken(tok)) { toast("日期时间格式不正确", "error"); return; }
    chosenAbs.add(tok);
    renderChips();
  };
  // Prefill the custom reminder with the day before expiry at 09:00:00.
  const prefillAbs = () => {
    const exp = $("#se-expiry").value;
    if (!exp) return;
    const d = new Date(exp + "T09:00:00");
    d.setDate(d.getDate() - 1);
    const p = (n) => String(n).padStart(2, "0");
    $("#se-abs").value = d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + "T" + p(d.getHours()) + ":" + p(d.getMinutes()) + ":00";
  };
  prefillAbs();
  $("#se-expiry").addEventListener("change", prefillAbs);
  $("#se-name").focus();
  $("#se-cancel").onclick = closeModal;
  if (!isNew) $("#se-del").onclick = () => confirmModal("删除订阅", "确定要删除订阅「" + sub.name + "」吗？删除后将不再提醒。", "删除", async () => {
    try { await App().DeleteSub(sub.id); await refreshSubs(); renderSubs(); toast("已删除", "success"); } catch (e) { toastErr(e); }
  });
  $("#se-save").onclick = async () => {
    const days = [...Array.from(chosenOff).sort((a, b) => b - a).map(formatOffsetToken), ...Array.from(chosenAbs).sort()].join(",");
    try {
      await App().SaveSub(sub ? sub.id : "", $("#se-name").value, $("#se-expiry").value, days, $("#se-price").value, $("#se-notes").value, $("#se-auto").checked, $("#se-url").value, $("#se-user").value, $("#se-pw").value, Number($("#se-period").value));
      closeModal(); await refreshSubs(); renderSubs(); toast("已保存", "success");
    } catch (e) { toastErr(e); }
  };
}

// ---------- settings ----------
function settingsFormDTO() {
  return {
    host: $("#st-host").value, port: parseInt($("#st-port").value, 10) || 0,
    username: $("#st-user").value, password: $("#st-pass").value,
    from: $("#st-from").value, to: $("#st-to").value,
    tlsMode: $("#st-tls").value, sendKey: $("#st-sendkey").value,
    iyuu: $("#st-iyuu").value,
    autostart: $("#st-autostart") ? $("#st-autostart").checked : false,
    tray: $("#st-tray") ? $("#st-tray").checked : true,
    remindSender: $("#st-remindsender") ? $("#st-remindsender").value : "server",
  };
}
function syncSectionHTML() {
  if (IS_WAILS) {
    const c = state.syncConfig || { url: "", token: "", status: "" };
    return '<div class="card section-card"><div class="section-title">' + ICONS.refresh + '与网页版同步</div>' +
      '<div class="section-desc">把小管家网页版部署到你的服务器后，在这里填上服务器地址和同步令牌，备忘、账号密码、订阅和设置就会自动双向同步。账号密码只同步加密后的密文。</div>' +
      '<div class="f-group"><label class="f-label">服务器地址</label><input type="text" id="sy-url" placeholder="https://你的域名" value="' + esc(c.url) + '">' +
      '<div class="f-hint">建议使用 HTTPS 地址，同步令牌和设置会通过这个连接传输。</div></div>' +
      '<div class="f-group"><label class="f-label">同步令牌</label><input type="text" id="sy-token" class="mono" placeholder="在网页版「设置」里查看" value="' + esc(c.token) + '"></div>' +
      '<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" id="sy-save">保存同步设置</button><button class="btn" id="sy-now">立即同步</button></div>' +
      '<div class="result-text" id="sy-status">' + esc(c.status || "") + '</div></div>';
  }
  return '<div class="card section-card"><div class="section-title">' + ICONS.refresh + '与本地版同步</div>' +
    '<div class="section-desc">在本地版小管家的「设置 → 与网页版同步」里填上这个服务器的地址和下面的同步令牌，两边的数据就会自动保持一致。</div>' +
    '<div class="f-group"><label class="f-label">同步令牌</label><div style="display:flex;gap:8px"><input type="text" id="sy-web-token" class="mono" readonly value="' + esc(state.syncToken || "") + '"><button class="btn" id="sy-copy-token" style="flex:none">复制</button></div>' +
    '<div class="f-hint">令牌相当于同步的钥匙，不要发给别人。泄露后可重新生成，旧令牌立即失效。</div></div>' +
    '<button class="btn" id="sy-regen-token">重新生成令牌</button></div>' +

    '<div class="card section-card"><div class="section-title">' + ICONS.shield + '网页版账号</div>' +
    '<div class="f-row"><div class="f-group"><label class="f-label">当前登录密码</label><input type="password" id="sy-old-pw"></div>' +
    '<div class="f-group"><label class="f-label">新登录密码（至少 6 位）</label><input type="password" id="sy-new-pw"></div></div>' +
    '<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" id="sy-change-pw">修改登录密码</button><button class="btn btn-ghost-danger" id="sy-logout">退出登录</button></div></div>';
}

function renderSettings() {
  const s = state.settings || { host: "", port: 465, username: "", password: "", from: "", to: "", tlsMode: "implicit", sendKey: "", iyuu: "", autostart: false, tray: true };
  const presetOpts = state.presets.map((p) => '<option value="' + esc(p.name) + '">' + esc(p.name) + '</option>').join("") + '<option value="custom">自定义</option>';
  const dark = document.documentElement.dataset.theme === "dark";
  $("#view").innerHTML =
    '<div class="view-head"><div><div class="view-title">设置</div><div class="view-sub">配置提醒方式，订阅到期前自动通知你</div></div></div>' +

    '<div class="card section-card"><div class="section-title">' + ICONS.mail + '邮件提醒</div>' +
    '<div class="section-desc">订阅到期前，小管家会用你自己的邮箱给自己发一封提醒邮件。QQ/163 邮箱需要先在邮箱设置里开启 SMTP 并生成「授权码」。</div>' +
    '<div class="f-row"><div class="f-group"><label class="f-label">邮箱服务商</label><select id="st-preset">' + presetOpts + '</select><div class="f-hint" id="st-preset-note"></div></div>' +
    '<div class="f-group"><label class="f-label">加密方式</label><select id="st-tls"><option value="implicit">SSL/TLS（465 端口）</option><option value="starttls">STARTTLS（587 端口）</option><option value="none">不加密（不推荐）</option></select></div></div>' +
    '<div class="f-row"><div class="f-group"><label class="f-label">SMTP 服务器</label><input type="text" id="st-host" value="' + esc(s.host) + '"></div>' +
    '<div class="f-group"><label class="f-label">端口</label><input type="number" id="st-port" value="' + s.port + '"></div></div>' +
    '<div class="f-row"><div class="f-group"><label class="f-label">邮箱账号</label><input type="text" id="st-user" placeholder="you@qq.com" value="' + esc(s.username) + '"></div>' +
    '<div class="f-group"><label class="f-label">授权码 / 密码</label><input type="password" id="st-pass" placeholder="邮箱授权码（不是登录密码）" value="' + esc(s.password) + '"></div></div>' +
    '<div class="f-row"><div class="f-group"><label class="f-label">发件人（留空则用邮箱账号）</label><input type="text" id="st-from" value="' + esc(s.from) + '"></div>' +
    '<div class="f-group"><label class="f-label">收件人（留空则发给自己）</label><input type="text" id="st-to" value="' + esc(s.to) + '"></div></div>' +
    '<button class="btn" id="st-test-mail">发送测试邮件</button><div class="result-text" id="st-mail-result"></div></div>' +

    '<div class="card section-card"><div class="section-title">' + ICONS.chat + '微信提醒（Server酱）</div>' +
    '<div class="section-desc">通过 Server酱 把提醒推送到微信。免费版每天有一定额度，个人提醒足够用。</div>' +
    '<div class="f-group"><label class="f-label">SendKey</label><input type="text" id="st-sendkey" class="mono" placeholder="SCT… 或 sctp…t…" value="' + esc(s.sendKey) + '">' +
    '<div class="f-hint">获取方式：打开 <a id="st-sct-link">sct.ftqq.com</a>，用微信扫码登录，在「SendKey」页面复制你的 SendKey 粘贴到这里。</div></div>' +
    '<button class="btn" id="st-test-wx">发送测试微信</button><div class="result-text" id="st-wx-result"></div></div>' +

    '<div class="card section-card"><div class="section-title">' + ICONS.chat + '微信提醒（IYUU 爱语飞飞）</div>' +
    '<div class="section-desc">通过爱语飞飞把提醒推送到微信。和 Server酱 可以二选一，也可以两个都填、双通道一起发。</div>' +
    '<div class="f-group"><label class="f-label">IYUU 令牌（Token）</label><input type="text" id="st-iyuu" class="mono" placeholder="IYUU…" value="' + esc(s.iyuu || "") + '">' +
    '<div class="f-hint">获取方式：打开 <a id="st-iyuu-link">iyuu.cn</a>，用微信扫码登录，在用户中心复制你的令牌粘贴到这里。</div></div>' +
    '<button class="btn" id="st-test-iyuu">发送测试微信</button><div class="result-text" id="st-iyuu-result"></div></div>' +

    '<div class="card section-card"><div class="section-title">' + ICONS.sliders + '通用</div>' +
    (IS_WAILS
      ? '<div class="switch-row"><div class="sw-text"><div class="sw-title">开机自动启动</div><div class="sw-sub">电脑开机后小管家自动在托盘运行，不会错过提醒</div></div><label class="switch"><input type="checkbox" id="st-autostart"' + (s.autostart ? " checked" : "") + '><span class="track"></span></label></div>' +
        '<div class="switch-row"><div class="sw-text"><div class="sw-title">关闭窗口时最小化到托盘</div><div class="sw-sub">点窗口关闭按钮时不退出，继续在后台提醒；从托盘菜单可完全退出</div></div><label class="switch"><input type="checkbox" id="st-tray"' + (s.tray ? " checked" : "") + '><span class="track"></span></label></div>'
      : '') +
    '<div class="f-group"><label class="f-label">提醒由谁发送</label><select id="st-remindsender"><option value="server">服务器（网页版）发送 — 推荐，电脑关机也能提醒</option><option value="desktop">本地版发送 — 需要电脑开机且小管家在运行</option></select>' +
    '<div class="f-hint">本地版和网页版共用一份「已提醒」记录，只有一方发送，不会重复提醒。未开启同步时，本地版会自动发送。</div></div>' +
    '<div class="switch-row"><div class="sw-text"><div class="sw-title">深色模式</div><div class="sw-sub">切换界面的深浅配色</div></div><label class="switch"><input type="checkbox" id="st-dark"' + (dark ? " checked" : "") + '><span class="track"></span></label></div></div>' +

    syncSectionHTML() +

    '<div class="card section-card"><div class="section-title">' + ICONS.folder + '数据</div>' +
    (IS_WAILS
      ? '<div class="section-desc">所有数据（备忘、加密后的密码、订阅）都保存在这台电脑上。开启同步后，数据还会加密同步到你的服务器。</div>' +
        '<div class="f-group"><label class="f-label">数据文件夹</label><input type="text" readonly value="' + esc(state.dataDir) + '"></div>' +
        '<button class="btn" id="st-open-dir">打开数据文件夹</button>'
      : '<div class="section-desc">数据保存在服务器的 MySQL 数据库中，本地版开启同步后会与这里保持一致。账号密码在服务器上只保存加密后的密文，主密码不会上传。</div>' +
        '<div class="f-group"><label class="f-label">数据存储</label><input type="text" readonly value="' + esc(state.dataDir) + '"></div>') +
    '</div>' +

    '<div class="save-bar"><button class="btn btn-primary" id="st-save" style="padding:11px 26px">保存全部设置</button></div>';

  $("#st-tls").value = s.tlsMode || "implicit";
  $("#st-remindsender").value = s.remindSender || "server";
  wireSyncSection();
  const matchPreset = () => {
    const p = state.presets.find((x) => x.host === $("#st-host").value.trim());
    $("#st-preset").value = p ? p.name : "custom";
    $("#st-preset-note").textContent = p ? p.note : "";
  };
  matchPreset();
  $("#st-preset").addEventListener("change", (e) => {
    const p = state.presets.find((x) => x.name === e.target.value);
    if (p) { $("#st-host").value = p.host; $("#st-port").value = p.port; $("#st-tls").value = p.tlsMode; $("#st-preset-note").textContent = p.note; }
    else $("#st-preset-note").textContent = "";
  });
  $("#st-sct-link").onclick = () => App().OpenURL("https://sct.ftqq.com");
  $("#st-iyuu-link").onclick = () => App().OpenURL("https://iyuu.cn");
  $("#st-test-mail").onclick = async (e) => {
    const btn = e.currentTarget, res = $("#st-mail-result");
    btn.disabled = true; res.className = "result-text"; res.textContent = "发送中…";
    try { const msg = await App().TestEmail(settingsFormDTO()); res.textContent = msg; res.classList.add(msg.startsWith("发送失败") ? "err" : "ok"); }
    catch (err) { res.textContent = String(err); res.classList.add("err"); } finally { btn.disabled = false; }
  };
  $("#st-test-wx").onclick = async (e) => {
    const btn = e.currentTarget, res = $("#st-wx-result");
    btn.disabled = true; res.className = "result-text"; res.textContent = "发送中…";
    try { const msg = await App().TestWeChat($("#st-sendkey").value); res.textContent = msg; res.classList.add(msg.startsWith("发送失败") || msg.startsWith("请先") ? "err" : "ok"); }
    catch (err) { res.textContent = String(err); res.classList.add("err"); } finally { btn.disabled = false; }
  };
  $("#st-test-iyuu").onclick = async (e) => {
    const btn = e.currentTarget, res = $("#st-iyuu-result");
    btn.disabled = true; res.className = "result-text"; res.textContent = "发送中…";
    try { const msg = await App().TestIYUU($("#st-iyuu").value); res.textContent = msg; res.classList.add(msg.startsWith("发送失败") || msg.startsWith("请先") ? "err" : "ok"); }
    catch (err) { res.textContent = String(err); res.classList.add("err"); } finally { btn.disabled = false; }
  };
  $("#st-dark").addEventListener("change", (e) => setTheme(e.target.checked ? "dark" : "light"));
  const openDirBtn = $("#st-open-dir");
  if (openDirBtn) openDirBtn.onclick = () => App().OpenDataDir();
  $("#st-save").onclick = async () => {
    try {
      await App().SaveSettings(settingsFormDTO());
      state.settings = await App().GetSettings();
      toast("设置已保存", "success");
    } catch (e) { toastErr(e); }
  };
}

function wireSyncSection() {
  if (IS_WAILS) {
    const saveBtn = $("#sy-save");
    if (saveBtn) saveBtn.onclick = async () => {
      try {
        const status = await App().SaveSyncConfig($("#sy-url").value.trim(), $("#sy-token").value.trim());
        state.syncConfig = await App().GetSyncConfig();
        const el = $("#sy-status"); if (el) el.textContent = status;
        toast("同步设置已保存", "success");
      } catch (e) { toastErr(e); }
    };
    const nowBtn = $("#sy-now");
    if (nowBtn) nowBtn.onclick = async () => {
      nowBtn.disabled = true;
      try {
        const status = await App().SyncNow();
        state.syncConfig = await App().GetSyncConfig();
        const el = $("#sy-status"); if (el) el.textContent = status;
        toast("同步完成", "success");
      } catch (e) { toastErr(e); } finally { nowBtn.disabled = false; }
    };
  } else {
    const copyBtn = $("#sy-copy-token");
    if (copyBtn) copyBtn.onclick = async () => { await App().CopyText($("#sy-web-token").value, false); toast("同步令牌已复制", "success"); };
    const regenBtn = $("#sy-regen-token");
    if (regenBtn) regenBtn.onclick = () => confirmModal("重新生成令牌", "重新生成后旧令牌立即失效，本地版需要换成新令牌才能继续同步。确定吗？", "重新生成", async () => {
      try {
        const t = await App().RegenerateSyncToken();
        state.syncToken = t.token;
        const inp = $("#sy-web-token"); if (inp) inp.value = t.token;
        toast("新令牌已生成", "success");
      } catch (e) { toastErr(e); }
    });
    const pwBtn = $("#sy-change-pw");
    if (pwBtn) pwBtn.onclick = async () => {
      try {
        await App().ChangeLoginPassword($("#sy-old-pw").value, $("#sy-new-pw").value);
        $("#sy-old-pw").value = ""; $("#sy-new-pw").value = "";
        toast("登录密码已修改", "success");
      } catch (e) { toastErr(e); }
    };
    const logoutBtn = $("#sy-logout");
    if (logoutBtn) logoutBtn.onclick = async () => { await App().Logout(); location.reload(); };
  }
}

// ---------- theme ----------
function setTheme(t) {
  document.documentElement.dataset.theme = t;
  localStorage.setItem("xgj-theme", t);
  $("#theme-toggle-text").textContent = t === "dark" ? "浅色模式" : "深色模式";
  const dk = $("#st-dark"); if (dk) dk.checked = t === "dark";
}
function initTheme() {
  const saved = localStorage.getItem("xgj-theme");
  const sysDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  setTheme(saved || (sysDark ? "dark" : "light"));
}

// ---------- init ----------
async function loadAllData() {
  await refreshMemos();
  await refreshVault();
  await refreshSubs();
  state.settings = await App().GetSettings();
  state.presets = (await App().Presets()) || [];
  state.dataDir = await App().GetDataDir();
  if (IS_WAILS) {
    try { state.syncConfig = await App().GetSyncConfig(); } catch { state.syncConfig = null; }
  } else {
    try { state.syncToken = (await App().GetSyncToken()).token || ""; } catch { state.syncToken = ""; }
  }
}

let uiSetupDone = false;
async function init() {
  initTheme();
  if (!uiSetupDone) {
    uiSetupDone = true;
    // Bind navigation first, before any auth early-return, so the sidebar
    // works no matter which path (fresh login overlay or existing session)
    // brought the user here. Delegation keeps it bound for good.
    document.addEventListener("click", (e) => {
      const b = e.target && e.target.closest ? e.target.closest(".nav-item") : null;
      if (b) switchView(b.dataset.view);
    });
    $("#theme-toggle").onclick = () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
    if (window.runtime && window.runtime.EventsOn) {
      window.runtime.EventsOn("subs-updated", async () => {
        await refreshSubs();
        if (state.view === "subs") renderSubs();
      });
      window.runtime.EventsOn("data-synced", async () => {
        await loadAllData();
        if (!$("#modal-root").innerHTML) render();
      });
      window.runtime.EventsOn("vault-locked", async () => {
        await refreshVault();
        if (state.view === "vault") renderVault();
        toast("保险箱已锁定");
      });
      window.runtime.EventsOn("vault-locked-sync", async () => {
        await refreshVault();
        if (state.view === "vault") renderVault();
        toast("主密码已在其他设备修改，保险箱已锁定，请用新主密码解锁", "error");
      });
    }
    if (!IS_WAILS) {
      setInterval(async () => {
        if ($("#login-overlay") || $("#modal-root").innerHTML) return;
        try { await loadAllData(); render(); } catch { /* offline or session expired; login overlay handles 401 */ }
      }, 60000);
    }
  }
  if (!IS_WAILS) {
    const note = document.querySelector(".foot-note");
    if (note) note.textContent = "数据保存在你的服务器上";
    const ok = await webBootCheck();
    if (!ok) return;
  }
  try { await loadAllData(); } catch (e) { toastErr(e); }
  render();
}

document.addEventListener("DOMContentLoaded", init);
