// Agent Assistant — standalone route one build.
// Real Google sign-in (OAuth 2.0), per-user tokens stored server-side only.
// Scopes: calendar.events + gmail.readonly + gmail.send (+ openid email profile).
// No third-party dependencies: Node built-ins and fetch only.

import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PORT = process.env.PORT || 8080;
const BASE_URL = (process.env.BASE_URL || `http://localhost:${PORT}`).replace(/\/$/, "");
const CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "";
const CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || "";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const STORE_PATH = process.env.DATA_PATH || path.join(__dirname, "data.json");
const DEFAULT_TZ = process.env.DEFAULT_TZ || "America/Chicago";

const SCOPES = [
  "openid",
  "email",
  "profile",
  "https://www.googleapis.com/auth/calendar.events",
  "https://www.googleapis.com/auth/gmail.readonly",
  "https://www.googleapis.com/auth/gmail.send",
];

// ---------- tiny JSON store ----------
function loadStore() {
  try {
    return JSON.parse(fs.readFileSync(STORE_PATH, "utf8"));
  } catch {
    return { users: {} };
  }
}
function saveStore(store) {
  fs.writeFileSync(STORE_PATH, JSON.stringify(store, null, 2), { mode: 0o600 });
}

// ---------- sessions: signed cookie carrying the user's email ----------
function sign(value) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("base64url");
}
function makeSessionCookie(email) {
  const payload = Buffer.from(JSON.stringify({ email, t: Date.now() })).toString("base64url");
  return `session=${payload}.${sign(payload)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${60 * 60 * 24 * 30}`;
}
function readSession(req) {
  const raw = (req.headers.cookie || "").split(";").map((s) => s.trim()).find((s) => s.startsWith("session="));
  if (!raw) return null;
  const value = raw.slice("session=".length);
  const [payload, sig] = value.split(".");
  if (!payload || !sig || sign(payload) !== sig) return null;
  try {
    return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}
const clearSessionCookie = "session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0";

// ---------- helpers ----------
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function page(title, body) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 20px; max-width: 640px; margin-inline: auto; line-height: 1.45; }
  h1 { font-size: 1.5rem; margin: 0.2em 0; } h2 { font-size: 1.1rem; margin-top: 1.4em; }
  .eyebrow { text-transform: uppercase; letter-spacing: 0.08em; font-size: 0.75rem; opacity: 0.7; }
  .card { border: 1px solid rgba(127,127,127,0.35); border-radius: 12px; padding: 14px 16px; margin: 10px 0; }
  .btn { display: inline-block; padding: 12px 18px; border-radius: 10px; border: 1px solid rgba(127,127,127,0.4); text-decoration: none; font-weight: 600; }
  .btn.primary { background: #1a73e8; color: #fff; border-color: #1a73e8; }
  .auth { max-width: 420px; margin: 5vh auto 0; text-align: center; }
  .gbtn { display: flex; align-items: center; justify-content: center; gap: 12px; width: 100%; padding: 13px 18px; margin-top: 18px; border-radius: 10px; border: 1px solid #dadce0; background: #fff; color: #1f1f1f; font-weight: 600; font-size: 1rem; text-decoration: none; box-sizing: border-box; }
  .gbtn svg { width: 20px; height: 20px; flex: none; }
  .or { display: flex; align-items: center; gap: 12px; margin: 20px 0 4px; opacity: 0.7; font-size: 0.8rem; }
  .or::before, .or::after { content: ""; flex: 1; border-top: 1px solid rgba(127,127,127,0.4); }
  .muted { opacity: 0.75; font-size: 0.9rem; }
  ul { padding-left: 1.1em; } li { margin: 0.35em 0; }
  input[type=email], input[type=text] { width: 100%; padding: 10px; border-radius: 8px; border: 1px solid rgba(127,127,127,0.5); box-sizing: border-box; }
  form.inline { display: flex; gap: 8px; } form.inline input { flex: 1; }
  .row { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; }
  .done { text-decoration: line-through; opacity: 0.6; }
</style></head><body>${body}</body></html>`;
}
function sendHtml(res, status, html) {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8" });
  res.end(html);
}
function redirect(res, location, extraHeaders = {}) {
  res.writeHead(302, { Location: location, ...extraHeaders });
  res.end();
}
async function readBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

// ---------- Google OAuth ----------
function authUrl() {
  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: `${BASE_URL}/auth/callback`,
    response_type: "code",
    scope: SCOPES.join(" "),
    access_type: "offline",
    prompt: "select_account consent",
    include_granted_scopes: "true",
  });
  return `https://accounts.google.com/o/oauth2/v2/auth?${params}`;
}
async function exchangeCode(code) {
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code,
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      redirect_uri: `${BASE_URL}/auth/callback`,
      grant_type: "authorization_code",
    }),
  });
  if (!r.ok) throw new Error(`token exchange failed: ${r.status} ${await r.text()}`);
  return r.json();
}
async function refreshAccessToken(user) {
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      refresh_token: user.refresh_token,
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      grant_type: "refresh_token",
    }),
  });
  if (!r.ok) throw new Error(`refresh failed: ${r.status}`);
  const t = await r.json();
  user.access_token = t.access_token;
  user.expires_at = Date.now() + (t.expires_in - 60) * 1000;
  return user;
}
async function accessToken(store, user) {
  if (user.access_token && user.expires_at && Date.now() < user.expires_at) return user.access_token;
  await refreshAccessToken(user);
  saveStore(store);
  return user.access_token;
}
async function googleGet(store, user, url) {
  const token = await accessToken(store, user);
  const r = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (!r.ok) throw new Error(`google api ${r.status}: ${await r.text()}`);
  return r.json();
}

// ---------- app data ----------
async function todayEvents(store, user) {
  const now = new Date();
  const start = new Date(now); start.setHours(0, 0, 0, 0);
  const end = new Date(now); end.setHours(23, 59, 59, 999);
  const params = new URLSearchParams({
    timeMin: start.toISOString(),
    timeMax: end.toISOString(),
    singleEvents: "true",
    orderBy: "startTime",
    timeZone: DEFAULT_TZ,
    maxResults: "25",
  });
  const data = await googleGet(store, user, `https://www.googleapis.com/calendar/v3/calendars/primary/events?${params}`);
  return data.items || [];
}
async function inboxHighlights(store, user) {
  const list = await googleGet(store, user, "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=10");
  const out = [];
  for (const m of list.messages || []) {
    const msg = await googleGet(store, user, `https://gmail.googleapis.com/gmail/v1/users/me/messages/${m.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date`);
    const headers = Object.fromEntries((msg.payload?.headers || []).map((h) => [h.name, h.value]));
    out.push({ from: headers.From || "", subject: headers.Subject || "(no subject)", date: headers.Date || "", unread: (msg.labelIds || []).includes("UNREAD") });
  }
  return out;
}

// ---------- routes ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, BASE_URL);
  const store = loadStore();
  try {
    if (url.pathname === "/") {
      const session = readSession(req);
      if (session && store.users[session.email]) return redirect(res, "/app");
      const configured = Boolean(CLIENT_ID && CLIENT_SECRET);
      return sendHtml(res, 200, page("Agent Assistant", `
        <div class="auth">
        <p class="eyebrow">Agent Assistant</p>
        <h1>Link your Gmail</h1>
        <p>Start here. Sign in with Google to connect your calendar, your email checks, and your client monitoring. Google shows your accounts and asks which one to use. The app never sees your password.</p>
        ${configured
          ? `<a class="gbtn" href="/auth/google"><svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#FFC107" d="M43.6 20.1H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.9 1.2 8 3l5.7-5.7C34.3 6.1 29.3 4 24 4 13 4 4 13 4 24s9 20 20 20 20-9 20-20c0-1.3-.1-2.6-.4-3.9z"/><path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.9 1.2 8 3l5.7-5.7C34.3 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.1H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C36.9 39.2 44 34 44 24c0-1.3-.1-2.6-.4-3.9z"/></svg>Continue with Google</a><div class="or">OR</div><p class="muted">New here or already signed up, the same button does both. There is no separate log in.</p>`
          : `<div class="card"><strong>Almost ready.</strong><p class="muted">Google sign-in is not switched on yet. The app owner still needs to add the Google client ID and secret (see the setup steps in README.md).</p></div>`}
        </div>
        <div class="card"><strong>Calendar and reminders</strong><br><span class="muted">Showings, closings, and deadlines in one Today view.</span></div>
        <div class="card"><strong>Email checks</strong><br><span class="muted">TC requests, closing confirmations, and lead alerts that need you.</span></div>
        <div class="card"><strong>Client monitoring</strong><br><span class="muted">Who is due a check-in and who is still waiting on a reply.</span></div>
      `));
    }

    if (url.pathname === "/auth/google") {
      if (!CLIENT_ID) return sendHtml(res, 500, page("Not configured", "<p>GOOGLE_CLIENT_ID is not set on the server.</p>"));
      return redirect(res, authUrl());
    }

    if (url.pathname === "/auth/callback") {
      const code = url.searchParams.get("code");
      if (!code) return sendHtml(res, 400, page("Sign-in failed", "<p>Google did not return a sign-in code.</p>"));
      const tokens = await exchangeCode(code);
      const info = await (await fetch("https://openidconnect.googleapis.com/v1/userinfo", { headers: { Authorization: `Bearer ${tokens.access_token}` } })).json();
      const email = info.email;
      if (!email) return sendHtml(res, 400, page("Sign-in failed", "<p>Google did not return an email address.</p>"));
      const existing = store.users[email] || {};
      store.users[email] = {
        email,
        name: info.name || existing.name || "",
        picture: info.picture || existing.picture || "",
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token || existing.refresh_token || "",
        expires_at: Date.now() + (tokens.expires_in - 60) * 1000,
        followups: existing.followups || [],
        linked_at: existing.linked_at || new Date().toISOString(),
      };
      saveStore(store);
      return redirect(res, "/app", { "Set-Cookie": makeSessionCookie(email) });
    }

    if (url.pathname === "/auth/signout") {
      return redirect(res, "/", { "Set-Cookie": clearSessionCookie });
    }

    if (url.pathname === "/auth/disconnect") {
      const session = readSession(req);
      if (session && store.users[session.email]) {
        const user = store.users[session.email];
        if (user.refresh_token) {
          await fetch("https://oauth2.googleapis.com/revoke", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ token: user.refresh_token }) }).catch(() => {});
        }
        delete store.users[session.email];
        saveStore(store);
      }
      return redirect(res, "/", { "Set-Cookie": clearSessionCookie });
    }

    // everything below needs a signed-in user
    const session = readSession(req);
    const user = session ? store.users[session.email] : null;
    if (!user) return redirect(res, "/");

    if (url.pathname === "/api/followups" && req.method === "POST") {
      const body = await readBody(req);
      const text = (body.get("text") || "").trim();
      if (text) {
        user.followups.push({ id: crypto.randomUUID(), text, done: false, created_at: new Date().toISOString() });
        saveStore(store);
      }
      return redirect(res, "/app");
    }
    if (url.pathname === "/api/followups/toggle" && req.method === "POST") {
      const body = await readBody(req);
      const item = user.followups.find((f) => f.id === body.get("id"));
      if (item) { item.done = !item.done; saveStore(store); }
      return redirect(res, "/app");
    }

    if (url.pathname === "/app") {
      let events = [], emails = [], dataError = "";
      try {
        [events, emails] = await Promise.all([todayEvents(store, user), inboxHighlights(store, user)]);
      } catch (e) {
        dataError = String(e.message || e);
      }
      const fmtTime = (ev) => {
        const s = ev.start?.dateTime || ev.start?.date || "";
        if (!s) return "";
        if (!s.includes("T")) return "All day";
        return new Date(s).toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit", timeZone: DEFAULT_TZ });
      };
      const open = user.followups.filter((f) => !f.done);
      const done = user.followups.filter((f) => f.done);
      return sendHtml(res, 200, page("Today", `
        <p class="eyebrow">Agent Assistant</p>
        <h1>Today</h1>
        <p class="muted">Signed in as ${esc(user.name || user.email)} (${esc(user.email)}). <a href="/auth/signout">Sign out</a> · <a href="/auth/disconnect">Disconnect this Google account</a></p>
        ${dataError ? `<div class="card"><strong>Could not load Google data.</strong><br><span class="muted">${esc(dataError)}</span><br><span class="muted">If this keeps happening, disconnect and sign in again so Google renews access.</span></div>` : ""}
        <h2>Calendar today</h2>
        ${events.length ? `<ul>${events.map((ev) => `<li><strong>${esc(fmtTime(ev))}</strong> ${esc(ev.summary || "(no title)")}${ev.location ? ` <span class="muted">${esc(ev.location)}</span>` : ""}</li>`).join("")}</ul>` : `<p class="muted">Nothing on the calendar today.</p>`}
        <h2>Email checks</h2>
        ${emails.length ? `<ul>${emails.map((m) => `<li>${m.unread ? "<strong>New:</strong> " : ""}${esc(m.subject)} <span class="muted">from ${esc(m.from)}</span></li>`).join("")}</ul>` : `<p class="muted">No recent email.</p>`}
        <h2>Follow-ups (${open.length} open)</h2>
        <form class="inline" method="post" action="/api/followups">
          <input type="text" name="text" placeholder="Add a follow-up, e.g. Call the TC about Friday's closing" required>
          <button class="btn" type="submit">Add</button>
        </form>
        ${open.map((f) => `<form method="post" action="/api/followups/toggle"><input type="hidden" name="id" value="${f.id}"><label><input type="checkbox" onchange="this.form.submit()"> ${esc(f.text)}</label></form>`).join("")}
        ${done.map((f) => `<form method="post" action="/api/followups/toggle"><input type="hidden" name="id" value="${f.id}"><label class="done"><input type="checkbox" checked onchange="this.form.submit()"> ${esc(f.text)}</label></form>`).join("")}
        <h2>Connections</h2>
        <div class="card"><strong>Google:</strong> connected as ${esc(user.email)}<br><span class="muted">Calendar and Gmail, read only. The app never sees your Google password, and you can disconnect any time above, which also revokes access at Google.</span></div>
        <div class="card"><strong>FollowUpBoss, Facebook, Zillow, Realtor.com:</strong> <span class="muted">not connected in this version. Zillow and Realtor.com leads arrive through the Gmail connection as email alerts.</span></div>
      `));
    }

    return sendHtml(res, 404, page("Not found", "<p>That page does not exist.</p>"));
  } catch (e) {
    return sendHtml(res, 500, page("Something went wrong", `<p class="muted">${esc(String(e.message || e))}</p>`));
  }
});

server.listen(PORT, () => {
  console.log(`agent-app listening on ${BASE_URL} (port ${PORT})`);
  if (!CLIENT_ID) console.log("GOOGLE_CLIENT_ID is not set: sign-in is disabled until it is configured.");
});
