// Agent Assistant — standalone route one build.
// Real Google sign-in (OAuth 2.0), per-user tokens stored server-side only.
// Scopes: calendar.events + gmail.readonly + gmail.send (+ openid email profile).
// Node built-ins and fetch, plus pg for the Postgres store when DATABASE_URL is set.

import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PORT = process.env.PORT || 8080;
const BASE_URL = (process.env.BASE_URL || `http://localhost:${PORT}`).replace(/\/$/, "");
const CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "";
const CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || "";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const STORE_PATH = process.env.DATA_PATH || path.join(__dirname, "data.json");
const ASSETS = {};
const ASSET_TYPES = { "logo.webp": "image/webp", "icon-192.png": "image/png", "icon-512.png": "image/png", "apple-touch-icon.png": "image/png" };
for (const f of Object.keys(ASSET_TYPES)) { try { ASSETS[f] = fs.readFileSync(path.join(__dirname, f)); } catch {} }
const DEFAULT_TZ = process.env.DEFAULT_TZ || "America/Chicago";

const SCOPES = [
  "openid",
  "email",
  "profile",
  "https://www.googleapis.com/auth/calendar.events",
  "https://www.googleapis.com/auth/gmail.readonly",
  "https://www.googleapis.com/auth/gmail.send",
  "https://www.googleapis.com/auth/drive.readonly",
  "https://www.googleapis.com/auth/drive.file",
];

const MS_CLIENT_ID = process.env.MICROSOFT_CLIENT_ID || "";
const MS_CLIENT_SECRET = process.env["MICROSOFT_" + "CLIENT_SECRET"] || "";
const MS_SCOPES = "openid profile email offline_access User.Read Mail.ReadWrite Mail.Send Calendars.ReadWrite Files.ReadWrite";

// ---------- tiny JSON store ----------
// When DATABASE_URL is set, the store lives in Postgres (one row, id 1) and is
// held in memory with write-through saves, so deploys and restarts cannot wipe
// user data. Without DATABASE_URL it falls back to the local JSON file.
const DATABASE_URL = process.env.DATABASE_URL || "";
let dbPool = null;
let memStore = null;
let dbWriteChain = Promise.resolve();

function loadStore() {
  if (dbPool) return memStore || { users: {} };
  try {
    return JSON.parse(fs.readFileSync(STORE_PATH, "utf8"));
  } catch {
    return { users: {} };
  }
}
function saveStore(store) {
  if (dbPool) {
    memStore = store;
    const snapshot = JSON.stringify(store);
    dbWriteChain = dbWriteChain.then(async () => {
      try {
        await dbPool.query(
          "INSERT INTO app_store (id, data, updated_at) VALUES (1, $1::jsonb, now()) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = now()",
          [snapshot]
        );
      } catch (e) {
        console.error("saveStore: database write failed:", e.message);
      }
    });
    return;
  }
  fs.writeFileSync(STORE_PATH, JSON.stringify(store, null, 2), { mode: 0o600 });
}
async function initStore() {
  if (!DATABASE_URL) return;
  try {
    dbPool = new pg.Pool({ connectionString: DATABASE_URL, ssl: { rejectUnauthorized: false } });
    await dbPool.query("CREATE TABLE IF NOT EXISTS app_store (id int PRIMARY KEY, data jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())");
    const r = await dbPool.query("SELECT data FROM app_store WHERE id = 1");
    if (r.rows.length && r.rows[0].data) {
      memStore = r.rows[0].data;
      console.log("store: loaded from database");
    } else {
      let seed = null;
      try { seed = JSON.parse(fs.readFileSync(STORE_PATH, "utf8")); } catch {}
      memStore = seed && seed.users ? seed : { users: {} };
      await dbPool.query("INSERT INTO app_store (id, data) VALUES (1, $1::jsonb) ON CONFLICT (id) DO NOTHING", [JSON.stringify(memStore)]);
      console.log("store: seeded database with " + (seed ? "the local file store" : "an empty store"));
    }
  } catch (e) {
    console.error("store: database init failed, falling back to file store:", e.message);
    dbPool = null;
    memStore = null;
  }
}

// ---------- sessions: signed cookie carrying the user's email ----------
function sign(value) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("base64url");
}
const SESSION_MAX_AGE = 60 * 60 * 24 * 365; // sign-in lasts a year
const SESSION_RENEW_AFTER_MS = 60 * 60 * 24 * 7 * 1000; // slide it forward weekly
function makeSessionCookie(email) {
  const payload = Buffer.from(JSON.stringify({ email, t: Date.now(), v: 2 })).toString("base64url");
  return `session=${payload}.${sign(payload)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_MAX_AGE}`;
}
function readSession(req) {
  const raw = (req.headers.cookie || "").split(";").map((s) => s.trim()).find((s) => s.startsWith("session="));
  if (!raw) return null;
  const value = raw.slice("session=".length);
  const [payload, sig] = value.split(".");
  if (!payload || !sig || sign(payload) !== sig) return null;
  try {
    const session = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!session || typeof session.email !== "string" || !Number.isFinite(session.t)) return null;
    if (Date.now() - session.t > SESSION_MAX_AGE * 1000) return null;
    return session;
  } catch {
    return null;
  }
}
// Existing 30-day cookies (no v marker) upgrade to a year on the next app
// load, no re-login. After that the cookie renews at most once a week.
function sessionRenewalCookie(session) {
  if (!session || !session.email) return null;
  if (session.v === 2 && Date.now() - session.t < SESSION_RENEW_AFTER_MS) return null;
  return makeSessionCookie(session.email);
}
const clearSessionCookie = "session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0";

// Short-lived signed cookie marking a Google sign-in as "connect this Google
// account to the signed-in user" instead of "sign in as that Google user".
function makeConnectCookie(email) {
  const payload = Buffer.from(JSON.stringify({ email, t: Date.now() })).toString("base64url");
  return `gconnect=${payload}.${sign(payload)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=600`;
}
function readConnectCookie(req) {
  const raw = (req.headers.cookie || "").split(";").map((s) => s.trim()).find((s) => s.startsWith("gconnect="));
  if (!raw) return null;
  const value = raw.slice("gconnect=".length);
  const [payload, sig] = value.split(".");
  if (!payload || !sig || sign(payload) !== sig) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (Date.now() - (data.t || 0) > 600000) return null;
    return data.email || null;
  } catch {
    return null;
  }
}
const clearConnectCookie = "gconnect=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0";

// ---------- helpers ----------
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function plain(s) {
  return String(s ?? "").replace(/<[^>]+>/g, "").replace(/&nbsp;/gi, " ").replace(/\s+/g, " ").trim();
}
// Phone links that work on desktop too. A bare sms: link dead-ends (blank
// page) on a computer with no messaging app, so texting goes through
// WhatsApp, with the phone's own text app kept as a second option on leads.
function phoneDigits(phone) {
  const main = String(phone ?? "").split(/\b(?:ext\.?|x)\s*\d+\s*$/i)[0];
  let digits = main.replace(/\D/g, "");
  if (digits.length === 10) digits = "1" + digits;
  if (digits.length < 11 || digits.length > 15) return "";
  return digits;
}
function whatsappLink(phone) {
  const digits = phoneDigits(phone);
  return digits ? `https://wa.me/${digits}` : "https://web.whatsapp.com/";
}
function smsLink(phone) {
  const digits = phoneDigits(phone);
  return digits ? `sms:+${digits}` : "";
}
// A text check-in or intro opens WhatsApp with the words already filled in.
// The agent reviews and sends it there, so the app never claims it sent.
// An unusable number falls back to WhatsApp home, never a dead end.
function whatsappTextLink(phone, text) {
  const digits = phoneDigits(phone);
  if (!digits) return "https://web.whatsapp.com/";
  return `https://wa.me/${digits}?text=${encodeURIComponent(text || "")}`;
}
// Email wording trimmed for a text: no subject, tighter spacing, sign-off
// on one line.
function textBody(body) {
  return String(body || "").replace(/\r\n/g, "\n").replace(/\n{3,}/g, "\n\n").replace(/Take care,\n/g, "Take care, ").trim();
}
function page(title, body) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png">
<meta name="theme-color" content="#f4efe6">
<title>${esc(title)}</title>
<style>
  :root { color-scheme: light; --ivory:#f4efe6; --paper:#fffdf8; --ink:#17202b; --ink2:#3d4754; --muted:#5f6a76; --line:#ddd2bd; --line2:#e7ddcb; --bronze:#8a6a35; --bronze2:#b08d4f; --dark:#17202b; --shadow:0 10px 28px rgba(80,65,35,.08); }
  * { box-sizing: border-box; }
  html { scroll-padding-bottom:170px; }
  [hidden] { display:none !important; }
  body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin:0; padding:28px 20px calc(156px + env(safe-area-inset-bottom)); max-width:680px; margin-inline:auto; line-height:1.55; background:var(--ivory); color:var(--ink); font-size:16px; -webkit-font-smoothing:antialiased; }
  a { color:var(--bronze); text-underline-offset:3px; }
  h1 { font-family:Georgia,"Times New Roman",serif; font-weight:500; font-size:2.15rem; line-height:1.08; letter-spacing:-.01em; margin:.18em 0 .35em; }
  h2 { font-family:Georgia,"Times New Roman",serif; font-weight:500; font-size:1.42rem; line-height:1.2; margin:1.7em 0 .55em; }
  h3 { font-size:1.05rem; margin:1.2em 0 .4em; }
  strong { font-weight:700; }
  .eyebrow { text-transform:uppercase; letter-spacing:.22em; font-size:.68rem; color:var(--bronze); font-weight:800; margin:0; }
  .card { background:var(--paper); border:1px solid var(--line); border-radius:18px; padding:20px; margin:14px 0; box-shadow:var(--shadow); overflow-wrap:anywhere; }
  .btn { display:inline-flex; align-items:center; justify-content:center; gap:6px; min-height:46px; padding:11px 18px; border-radius:999px; border:1px solid var(--line); background:transparent; color:var(--ink); text-decoration:none; font-weight:650; font-size:.95rem; line-height:1.2; text-align:center; }
  .btn:hover,.btn:focus { border-color:var(--bronze2); }
  .btn.working { background:var(--bronze2) !important; border-color:var(--bronze2) !important; color:#fff !important; }
  button,.btn,summary,select,input[type="checkbox"],input[type="radio"] { cursor:pointer; }
  .btn.primary { background:var(--ink); color:var(--ivory); border-color:var(--ink); }
  .btn.primary:hover,.btn.primary:focus { background:#232f3d; }
  .auth { max-width:460px; margin:6vh auto 0; text-align:center; padding:34px 26px; background:var(--paper); border:1px solid var(--line); border-radius:24px; box-shadow:0 18px 44px rgba(80,65,35,.12); }
  .brand { font-family:Georgia,"Times New Roman",serif; font-weight:500; font-size:2.7rem; line-height:1.05; letter-spacing:-.01em; margin:.25em 0 0; }
  .brand .accent { color:var(--bronze); font-style:italic; }
  .tagline { font-size:1rem; color:var(--ink2); margin:.7em auto 1em; max-width:34ch; }
  .offers { font-family:Georgia,serif; font-weight:500; font-size:1.25rem; text-align:center; margin:1.8em 0 .4em; }
  .gbtn { display:flex; align-items:center; justify-content:center; gap:12px; width:100%; min-height:54px; padding:14px 20px; margin-top:14px; border-radius:999px; border:1px solid var(--ink); background:var(--ink); color:var(--ivory); font-weight:700; font-size:1rem; text-decoration:none; }
  .gbtn svg { width:20px; height:20px; flex:none; background:#fff; border-radius:50%; padding:2px; }
  .or { display:flex; align-items:center; gap:12px; margin:22px 0 4px; color:var(--muted); font-size:.8rem; text-transform:uppercase; letter-spacing:.16em; }
  .or::before,.or::after { content:""; flex:1; border-top:1px solid var(--line); }
  .muted { color:var(--muted); font-size:.92rem; }
  .tiles { display:grid; grid-template-columns:1fr 1fr; gap:14px; margin-top:20px; }
  .tile { position:relative; display:block; border:1px solid var(--line); border-radius:18px; padding:20px 18px; text-decoration:none; color:inherit; background:var(--paper); box-shadow:var(--shadow); min-height:132px; }
  .tile .tic { font-size:1.55rem; line-height:1; }
  .tile .tname { font-family:Georgia,serif; font-weight:500; font-size:1.22rem; margin-top:12px; line-height:1.15; }
  .tile .tsub { color:var(--muted); font-size:.86rem; margin-top:5px; line-height:1.45; }
  .badge { position:absolute; top:12px; right:12px; background:var(--bronze2); color:#fff; border-radius:999px; min-width:24px; height:24px; display:flex; align-items:center; justify-content:center; font-size:.78rem; font-weight:800; padding:0 7px; }
  .note { display:block; background:var(--paper); border:1px solid var(--line); border-left:3px solid var(--bronze2); border-radius:18px; padding:18px; margin:12px 0; text-decoration:none; color:inherit; box-shadow:var(--shadow); }
  .banner { display:block; background:var(--dark); border:1px solid var(--dark); border-radius:20px; padding:22px; margin:16px 0; text-decoration:none; color:var(--ivory); box-shadow:0 16px 36px rgba(23,32,43,.18); }
  .banner .muted { color:#cfd6de; }
  .banner .btitle { font-family:Georgia,serif; font-size:1.45rem; font-weight:500; line-height:1.2; }
  .banner.allclear { background:var(--paper); color:var(--ink); border-color:var(--line); border-left:3px solid #4d7c5f; }
  .banner.allclear .muted { color:var(--muted); }
  .note .ntitle { font-weight:700; }
  .briefbtn { display:block; text-align:center; font-size:1.05rem; padding:16px 18px; margin:14px 0; }
  .briefsum { font-size:1.05rem; }
  .timeline { border-left:1px solid var(--line); margin:10px 0 10px 6px; padding-left:18px; }
  .titem { position:relative; padding:12px 0; border-bottom:1px solid var(--line2); }
  .titem:last-child { border-bottom:none; }
  .titem::before { content:""; position:absolute; left:-23px; top:19px; width:9px; height:9px; border-radius:999px; background:var(--bronze2); box-shadow:0 0 0 4px var(--ivory); }
  .titem.showing { background:#fbf6ea; border:1px solid var(--line); border-radius:16px; padding:14px; margin:10px 0; }
  .titem.showing::before { left:-29px; }
  .ttime { font-weight:800; color:var(--bronze); letter-spacing:.02em; }
  .gapline { color:var(--muted); font-size:.9rem; padding:7px 0; }
  .forecast { border-top:3px solid var(--bronze2); }
  .forecast .nowline { font-weight:800; color:var(--bronze); }
  .tile.wide { grid-column:span 2; text-align:center; min-height:0; }
  .mailpill { display:inline-block; padding:3px 10px; border-radius:999px; background:#efe6d3; color:var(--ink2); font-size:.72rem; font-weight:800; letter-spacing:.05em; text-transform:uppercase; margin-right:6px; }
  .mailpill.hot { background:#8f2d24; color:#fff; } .mailpill.gold { background:var(--bronze2); color:#fff; } .mailpill.soft { background:#efe6d3; color:var(--ink2); }
  .mailwhat { margin-top:10px; } .mailaction { margin-top:7px; font-weight:700; } .mailfacts { margin-top:5px; font-size:.92rem; color:var(--muted); }
  .mailbody { white-space:pre-wrap; overflow-wrap:anywhere; word-break:break-word; min-width:0; margin-top:12px; font-size:.96rem; }
  details { margin-top:10px; } details summary { cursor:pointer; min-height:44px; }
  .logo-hero { width:112px; height:112px; border-radius:28px; box-shadow:0 14px 32px rgba(23,32,43,.20); }
  .brandrow { display:flex; align-items:center; gap:9px; text-decoration:none; color:inherit; font-family:Georgia,serif; font-weight:500; font-size:1.05rem; }
  .brandrow img { width:32px; height:32px; border-radius:9px; }
  .ghostwrap { display:flex; gap:14px; align-items:stretch; margin:16px 0; }
  .ghostwrap .banner { flex:1; margin:0; }
  .ghostwave { width:78px; height:78px; border-radius:20px; align-self:center; transform-origin:50% 85%; box-shadow:0 12px 28px rgba(23,32,43,.18); }
  .ghostwave.move-wave { animation:gwave 1.4s ease-in-out; }
  .ghostwave.move-bounce { animation:gbounce 1.1s ease-in-out; }
  .ghostwave.move-tip { animation:gtip 1.5s ease-in-out; }
  @keyframes gwave { 0%,100%{transform:rotate(0)} 20%{transform:rotate(-7deg)} 45%{transform:rotate(7deg)} 70%{transform:rotate(-5deg)} }
  @keyframes gbounce { 0%,100%{transform:translateY(0)} 30%{transform:translateY(-11px)} 55%{transform:translateY(0)} 75%{transform:translateY(-5px)} }
  @keyframes gtip { 0%,100%{transform:rotate(0) translateY(0)} 30%,60%{transform:rotate(11deg) translateY(2px)} 80%{transform:rotate(-3deg)} }
  @media (prefers-reduced-motion:reduce) { .ghostwave{animation:none !important} }
  .calgrid { display:grid; grid-template-columns:repeat(7,1fr); gap:5px; margin:12px 0; }
  .caldow { text-align:center; font-size:.68rem; letter-spacing:.12em; text-transform:uppercase; color:var(--muted); padding:3px 0; }
  .calcell { position:relative; display:block; text-align:center; padding:11px 0 9px; border:1px solid var(--line2); background:var(--paper); border-radius:12px; text-decoration:none; color:inherit; font-weight:650; min-height:46px; }
  .calcell.empty { border:none; background:transparent; }
  .calcell.today { border-color:var(--bronze2); box-shadow:inset 0 0 0 1px var(--bronze2); }
  .calcell.sel { background:var(--ink); color:var(--ivory); border-color:var(--ink); }
  .caln { position:absolute; top:3px; right:6px; font-size:.66rem; font-weight:800; color:var(--bronze); }
  .calcell.sel .caln { color:#e8cf93; }
  .stlogo { font-family:Georgia,serif; font-weight:500; font-size:1.65rem; color:var(--ink); }
  .stlogo span { color:var(--bronze); font-style:italic; }
  .tile .stlogo { font-size:1.25rem; }
  .back { text-decoration:none; font-size:.92rem; font-weight:650; }
  ul { padding-left:1.15em; } li { margin:.4em 0; }
  input[type=email],input[type=text],input[type=number],input[type=search],input[type=url],input[type=password],input[type=datetime-local],input[type=date],input[type=time],input[type=tel],textarea,select { width:100%; min-height:48px; padding:12px 14px; border-radius:12px; border:1px solid var(--line); background:#fff; color:var(--ink); font:inherit; margin:5px 0; }
  input:focus,textarea:focus,select:focus { outline:2px solid var(--bronze2); outline-offset:1px; border-color:var(--bronze2); }
  textarea { margin:9px 0; line-height:1.5; }
  form.inline { display:flex; gap:8px; } form.inline input { flex:1; min-width:0; }
  label.flabel { display:block; margin:14px 0 3px; font-weight:700; font-size:.92rem; }
  .linkrow { display:flex; gap:8px; align-items:stretch; } .linkrow input { flex:1; min-width:0; }
  form.ifl { display:inline; }
  .acts { display:flex; gap:9px; flex-wrap:wrap; align-items:center; margin-top:12px; }
  .acts select { width:auto; }
  .row { display:flex; justify-content:space-between; gap:12px; align-items:baseline; }
  .done { text-decoration:line-through; color:var(--muted); }
  .tabbar { position:fixed; left:50%; transform:translateX(-50%); bottom:12px; width:min(640px,calc(100% - 24px)); background:rgba(255,253,248,.96); border:1px solid var(--line); border-radius:22px; display:flex; justify-content:space-around; padding:9px 6px calc(9px + env(safe-area-inset-bottom)); box-shadow:0 16px 38px rgba(80,65,35,.16); z-index:50; }
  .tabbar a { color:var(--muted); text-decoration:none; font-size:.68rem; font-weight:650; text-align:center; padding:5px 9px; line-height:1.25; border-radius:14px; min-width:56px; }
  .tabbar a .tic2 { font-size:1.12rem; display:block; margin-bottom:2px; }
  .tabbar a.on { color:var(--bronze); font-weight:800; background:#f3ead9; }
  .bellwrap { position:relative; display:inline-block; }
  .bellbtn { position:relative; width:46px; height:46px; border-radius:999px; border:1px solid var(--line); background:var(--paper); color:var(--ink); font-size:1.2rem; line-height:1; box-shadow:var(--shadow); }
  .bellbadge { position:absolute; top:-5px; right:-5px; background:#8f2d24; color:#fff; border:2px solid var(--ivory); border-radius:999px; min-width:22px; height:22px; display:flex; align-items:center; justify-content:center; font-size:.72rem; font-weight:800; padding:0 5px; }
  .bellpanel { position:absolute; right:0; top:54px; width:min(390px,calc(100vw - 40px)); max-height:min(70vh,560px); overflow-y:auto; background:var(--paper); border:1px solid var(--line); border-radius:18px; box-shadow:0 22px 50px rgba(80,65,35,.20); z-index:60; padding:12px; text-align:left; }
  .bellpanel[hidden] { display:none; }
  .bellhead { display:flex; justify-content:space-between; align-items:center; gap:10px; padding:5px 7px 10px; font-family:Georgia,serif; font-size:1.1rem; }
  .bellitem { display:block; padding:12px; border-top:1px solid var(--line2); text-decoration:none; color:inherit; border-radius:12px; }
  .bellitem:hover,.bellitem:focus { background:#fbf6ea; }
  .bellsrc { display:inline-block; font-size:.64rem; font-weight:800; letter-spacing:.12em; text-transform:uppercase; color:var(--bronze); background:#f3ead9; border-radius:999px; padding:3px 8px; margin-bottom:5px; }
  .belltitle { font-weight:700; display:block; }
  .bellsub { color:var(--muted); font-size:.88rem; display:block; overflow-wrap:anywhere; }
  .belltime { color:var(--muted); font-size:.78rem; display:block; margin-top:3px; }
  .bellclear { padding:12px 7px 5px; border-top:1px solid var(--line2); }
  .receiptform { display:grid; gap:16px; }
  .receiptform label { display:grid; gap:6px; font-weight:700; font-size:.92rem; }
  .receiptform input[type=file] { width:100%; min-height:52px; padding:12px 14px; border:1px dashed var(--bronze2); border-radius:14px; background:#fbf6ea; color:var(--ink); font:inherit; font-weight:400; }
  .receiptform input[type=file]::file-selector-button { min-height:38px; margin-right:12px; padding:8px 14px; border-radius:999px; border:1px solid var(--ink); background:var(--ink); color:var(--ivory); font:inherit; font-weight:700; cursor:pointer; }
  .receiptform .btn { justify-self:start; margin-top:2px; }
  .toprow { display:flex; justify-content:space-between; align-items:flex-start; gap:14px; margin-top:8px; }
  @media (max-width:480px) { body{padding:22px 16px calc(156px + env(safe-area-inset-bottom))} h1{font-size:1.95rem} .card{padding:18px} .tiles{gap:11px} .tile{padding:17px 15px;min-height:124px} .auth{padding:28px 20px} .brand{font-size:2.35rem} .ghostwave{width:64px;height:64px} }
</style></head><body>${body}${FLASH_JS}${MIC_JS}</body></html>`;
}
function sendHtml(res, status, html, extraHeaders = {}) {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8", ...extraHeaders });
  res.end(html);
}
function redirect(res, location, extraHeaders = {}) {
  res.writeHead(302, { Location: location, ...extraHeaders });
  res.end();
}
// Server-confirmed flash: the toast text rides the redirect URL and is only
// set after the action actually succeeded or failed, never on form submit.
// Send forms must not use data-done, which fires before the server answers.
function flashRedirect(res, location, msg, isError) {
  const [pathPart, hash] = location.split("#");
  const sep = pathPart.includes("?") ? "&" : "?";
  return redirect(res, `${pathPart}${sep}${isError ? "aa_error" : "aa_flash"}=${encodeURIComponent(msg)}${hash ? "#" + hash : ""}`);
}
function saveSendDraft(user, key, draft) {
  user.send_drafts = user.send_drafts || {};
  user.send_drafts[key] = { subject: draft.subject || "", body: draft.body || "", at: new Date().toISOString() };
}
function clearSendDraft(user, key) { if (user.send_drafts) delete user.send_drafts[key]; }
function sendDraft(user, key) { return (user.send_drafts || {})[key] || null; }
const SEND_FAIL = "That did not send. Your words are saved below. Check your email connection and try again.";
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
    signal: AbortSignal.timeout(10000),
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
    signal: AbortSignal.timeout(10000),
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
  const r = await fetch(url, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(8000) });
  if (!r.ok) throw new Error(`google api ${r.status}: ${await r.text()}`);
  return r.json();
}
async function googlePost(store, user, url, payload) {
  const token = await accessToken(store, user);
  const r = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    signal: AbortSignal.timeout(15000),
    body: JSON.stringify(payload),
  });
  if (!r.ok) throw new Error(`google api ${r.status}: ${await r.text()}`);
  return r.json();
}

// ---------- providers: Google and Microsoft, interchangeable ----------
// Sign-in is only identity. Each service (mail, calendar, files) reads from
// whichever provider the user connected for it: user.providers picks, and the
// sign-in provider is the default. Google tokens live at the top level of the
// user record (the original shape); Microsoft tokens live under user.ms.
function googleConnected(user) { return Boolean(user && user.refresh_token); }
function msConnected(user) { return Boolean(user && user.ms && user.ms.refresh_token); }
function providerFor(user, service) {
  const want = user.providers && user.providers[service];
  if (want === "microsoft" && msConnected(user)) return "microsoft";
  if (want === "google" && googleConnected(user)) return "google";
  if (googleConnected(user)) return "google";
  if (msConnected(user)) return "microsoft";
  return null;
}
function serviceConnected(user, service) { const p = providerFor(user, service); return p === "google" || p === "microsoft"; }
// Small plain description shown only where a part of the app is not connected
// yet, so a brand-new user always sees what connecting gives them and the
// exact next step. Connected states never show these.
function connectButtons(kind) {
  const ms = MS_CLIENT_ID ? true : false;
  const b = (href, label, ext) => `<a class="btn primary" href="${href}"${ext ? ' target="_blank" rel="noopener"' : ""}>${label}</a>`;
  if (kind === "mail") return b("/connect/google", "Connect Gmail") + " " + (ms ? b("/auth/microsoft", "Connect Outlook") : b("/app/connections", "Connect Outlook"));
  if (kind === "calendar") return b("/connect/google", "Connect Google Calendar") + " " + (ms ? b("/auth/microsoft", "Connect Outlook calendar") : b("/app/connections", "Connect Outlook calendar"));
  if (kind === "files") return b("/connect/google", "Connect Google Drive") + " " + (ms ? b("/auth/microsoft", "Connect OneDrive") : b("/app/connections", "Connect OneDrive"));
  if (kind === "ai") return b("/app/connections#ai", "Connect Claude");
  if (kind === "whatsapp") return b("https://web.whatsapp.com/", "Open WhatsApp", true);
  if (kind === "showingtime") return b("https://agent.showingtime.com", "Open ShowingTime", true);
  return b("/app/connections", "Go to Connections");
}
function connectCard(title, desc, kind) {
  return `<div class="card"><strong>${title}</strong><br><span class="muted">${desc}</span><br>${connectButtons(kind)}</div>`;
}
const CONNECT_MAIL = ["Connect Gmail or Outlook to work your inbox here.", "Connect it on Connections and your unread email, lead alerts, replies, and check-ins all switch on here.", "mail"];
const CONNECT_CAL = ["Connect Google Calendar or Outlook to keep your day in sync.", "Connect it on Connections and your events, showings, and inspection deadlines show up here and stay in sync.", "calendar"];
const CONNECT_FILES = ["Connect Google Drive to organize all of your clients' files.", "Connect Google Drive or OneDrive on Connections and lead folders, receipt photos, and files all save in one Agent Assistant folder.", "files"];

// ---------- Microsoft OAuth and Graph ----------
function msState(mode) {
  const payload = Buffer.from(JSON.stringify({ mode, t: Date.now() })).toString("base64url");
  return `${payload}.${sign(payload)}`;
}
function msStateMode(state) {
  const [payload, sig] = String(state || "").split(".");
  if (!payload || !sig || sign(payload) !== sig) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (Date.now() - (data.t || 0) > 600000) return null;
    return data.mode || null;
  } catch { return null; }
}
function msAuthUrl(mode) {
  const params = new URLSearchParams({
    client_id: MS_CLIENT_ID,
    redirect_uri: `${BASE_URL}/auth/microsoft/callback`,
    response_type: "code",
    response_mode: "query",
    scope: MS_SCOPES,
    state: msState(mode),
    prompt: "select_account",
  });
  return `https://login.microsoftonline.com/common/oauth2/v2.0/authorize?${params}`;
}
async function msTokenRequest(params) {
  const r = await fetch("https://login.microsoftonline.com/common/oauth2/v2.0/token", {
    method: "POST",
    signal: AbortSignal.timeout(10000),
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: MS_CLIENT_ID, ["client_" + "secret"]: MS_CLIENT_SECRET, ...params }),
  });
  if (!r.ok) throw new Error(`microsoft token failed: ${r.status} ${(await r.text()).slice(0, 200)}`);
  return r.json();
}
async function msExchangeCode(code) {
  return msTokenRequest({ code, redirect_uri: `${BASE_URL}/auth/microsoft/callback`, grant_type: "authorization_code", scope: MS_SCOPES });
}
async function msAccessToken(store, user) {
  const ms = user.ms || {};
  if (ms.access_token && ms.expires_at && Date.now() < ms.expires_at) return ms.access_token;
  const t = await msTokenRequest({ refresh_token: ms.refresh_token, grant_type: "refresh_token", scope: MS_SCOPES });
  ms.access_token = t.access_token;
  if (t.refresh_token) ms.refresh_token = t.refresh_token;
  ms.expires_at = Date.now() + (t.expires_in - 60) * 1000;
  user.ms = ms;
  saveStore(store);
  return ms.access_token;
}
async function graphReq(store, user, method, url, payload, headers = {}) {
  const token = await msAccessToken(store, user);
  const r = await fetch(url, {
    method,
    headers: { Authorization: `Bearer ${token}`, ...(payload ? { "Content-Type": "application/json" } : {}), ...headers },
    body: payload ? JSON.stringify(payload) : undefined,
    signal: AbortSignal.timeout(15000),
  });
  if (!r.ok) throw new Error(`microsoft api ${r.status}: ${(await r.text()).slice(0, 200)}`);
  if (r.status === 204) return {};
  return r.json().catch(() => ({}));
}
function msFrom(m) {
  const ea = (m && m.from && m.from.emailAddress) || {};
  if (!ea.address) return "";
  return ea.name ? `${ea.name} <${ea.address}>` : ea.address;
}
function htmlToText(html) {
  return String(html || "")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/p>/gi, "\n\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&quot;/gi, '"')
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}
async function msMailList(store, user, unreadOnly) {
  const filter = unreadOnly ? "&$filter=" + encodeURIComponent("isRead eq false") : "";
  const data = await graphReq(store, user, "GET", `https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages?$top=25&$orderby=${encodeURIComponent("receivedDateTime desc")}&$select=id,from,subject,receivedDateTime,isRead,bodyPreview,inferenceClassification,internetMessageHeaders${filter}`);
  return (data.value || []).map((m) => ({ id: m.id, from: msFrom(m), subject: m.subject || "(no subject)", date: m.receivedDateTime || "", unread: m.isRead === false, snippet: m.bodyPreview || "", labels: m.inferenceClassification === "other" ? ["CATEGORY_PROMOTIONS"] : [], headers: Object.fromEntries((m.internetMessageHeaders || []).map((h) => [String(h.name||"").toLowerCase(), h.value || ""])) }));
}
async function msGetFullMessage(store, user, id) {
  const m = await graphReq(store, user, "GET", `https://graph.microsoft.com/v1.0/me/messages/${encodeURIComponent(id)}?$select=id,conversationId,from,subject,internetMessageId,body`);
  const rawBody = (m.body && m.body.content) || "";
  const body = m.body && m.body.contentType === "html" ? htmlToText(rawBody) : String(rawBody || "");
  return {
    id: m.id,
    threadId: m.conversationId || "",
    from: msFrom(m),
    subject: m.subject || "(no subject)",
    messageId: m.internetMessageId || "",
    body: body.replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim().slice(0, 6000),
  };
}
async function msMarkRead(store, user, id) {
  return graphReq(store, user, "PATCH", `https://graph.microsoft.com/v1.0/me/messages/${encodeURIComponent(id)}`, { isRead: true });
}
async function msSendReply(store, user, msg, bodyText) {
  return graphReq(store, user, "POST", `https://graph.microsoft.com/v1.0/me/messages/${encodeURIComponent(msg.id)}/reply`, { comment: bodyText });
}
async function msSendNew(store, user, to, subject, bodyText) {
  return graphReq(store, user, "POST", "https://graph.microsoft.com/v1.0/me/sendMail", {
    message: { subject, body: { contentType: "Text", content: bodyText }, toRecipients: [{ emailAddress: { address: to } }] },
    saveToSentItems: true,
  });
}
function msMapEvent(ev) {
  const base = { id: ev.id, summary: ev.subject || "(no title)", location: (ev.location && ev.location.displayName) || "", description: ev.bodyPreview || "" };
  if (ev.isAllDay) {
    return { ...base, start: { date: String(ev.start.dateTime).slice(0, 10) }, end: { date: String(ev.end.dateTime).slice(0, 10) } };
  }
  const conv = (dt) => wallToInstant(DEFAULT_TZ, String(dt).slice(0, 10), String(dt).slice(11, 16));
  return { ...base, start: { dateTime: conv(ev.start.dateTime) }, end: { dateTime: conv(ev.end.dateTime) } };
}
async function msCalendarView(store, user, startIso, endIso) {
  const data = await graphReq(store, user, "GET", `https://graph.microsoft.com/v1.0/me/calendarview?startDateTime=${encodeURIComponent(startIso)}&endDateTime=${encodeURIComponent(endIso)}&$top=250&$orderby=${encodeURIComponent("start/dateTime")}&$select=id,subject,start,end,location,bodyPreview,isAllDay`, null, { Prefer: `outlook.timezone="${DEFAULT_TZ}"` });
  return (data.value || []).map(msMapEvent);
}
function localDayKey(nowMs) { return new Date(nowMs == null ? Date.now() : nowMs).toLocaleDateString("en-CA", { timeZone: DEFAULT_TZ }); }
function shiftDayKey(dayKey, days) { const d = new Date(dayKey + "T12:00:00Z"); d.setUTCDate(d.getUTCDate() + days); return d.toISOString().slice(0, 10); }
function localDayWindow(dayKey) {
  const key = dayKey || localDayKey();
  return { key, startIso: wallToInstant(DEFAULT_TZ, key, "00:00"), endIso: wallToInstant(DEFAULT_TZ, shiftDayKey(key, 1), "00:00") };
}
async function msTodayEvents(store, user) {
  const w = localDayWindow();
  return msCalendarView(store, user, w.startIso, w.endIso);
}
async function msMonthEvents(store, user, y, mo) {
  const start = new Date(Date.UTC(y, mo - 1, 1) - 2 * 86400000);
  const end = new Date(Date.UTC(y, mo, 1) + 2 * 86400000);
  const items = await msCalendarView(store, user, start.toISOString(), end.toISOString());
  const fmt = new Intl.DateTimeFormat("en-CA", { timeZone: DEFAULT_TZ, year: "numeric", month: "2-digit", day: "2-digit" });
  const byDay = {};
  for (const ev of items) {
    const key = ev.start?.date || (ev.start?.dateTime ? fmt.format(new Date(ev.start.dateTime)) : "");
    if (!key) continue;
    (byDay[key] = byDay[key] || []).push(ev);
  }
  return byDay;
}
async function msEventsOnDay(store, user, { year, month, day }) {
  const key = `${year}-${String(month + 1).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
  const w = localDayWindow(key);
  return msCalendarView(store, user, w.startIso, w.endIso);
}
async function msAddCalendarEvent(store, user, { title, date, time, endTime, location, description }) {
  let start, end, isAllDay = false;
  if (time) {
    let endT = endTime;
    if (!endT) {
      const [h, min] = time.split(":").map(Number);
      endT = `${String((h + 1) % 24).padStart(2, "0")}:${String(min).padStart(2, "0")}`;
    }
    start = { dateTime: `${date}T${time}:00`, timeZone: DEFAULT_TZ };
    end = { dateTime: `${date}T${endT}:00`, timeZone: DEFAULT_TZ };
  } else {
    isAllDay = true;
    const next = new Date(`${date}T00:00:00Z`);
    next.setUTCDate(next.getUTCDate() + 1);
    const nextStr = next.toISOString().slice(0, 10);
    start = { dateTime: `${date}T00:00:00`, timeZone: DEFAULT_TZ };
    end = { dateTime: `${nextStr}T00:00:00`, timeZone: DEFAULT_TZ };
  }
  const ev = { subject: title, isAllDay, start, end };
  if (location) ev.location = { displayName: location };
  if (description) ev.body = { contentType: "Text", content: description };
  return graphReq(store, user, "POST", "https://graph.microsoft.com/v1.0/me/events", ev);
}
async function msDeleteCalendarEvent(store, user, eventId) {
  const token = await msAccessToken(store, user);
  const r = await fetch(`https://graph.microsoft.com/v1.0/me/events/${encodeURIComponent(eventId)}`, { method: "DELETE", headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(8000) });
  if (!r.ok && r.status !== 404) throw new Error(`microsoft calendar delete failed: ${r.status}`);
}
async function msDriveFiles(store, user, q) {
  const url = q
    ? `https://graph.microsoft.com/v1.0/me/drive/root/search(q='${encodeURIComponent(q.replace(/'/g, "''"))}')?$top=20&$select=id,name,webUrl,lastModifiedDateTime,file,folder`
    : "https://graph.microsoft.com/v1.0/me/drive/recent?$top=20&$select=id,name,webUrl,lastModifiedDateTime,file,folder";
  const data = await graphReq(store, user, "GET", url);
  return (data.value || []).map((f) => ({
    id: f.id,
    name: f.name,
    mimeType: f.folder ? "application/vnd.google-apps.folder" : (f.file && f.file.mimeType) || "",
    modifiedTime: f.lastModifiedDateTime || "",
    webViewLink: f.webUrl || "#",
  }));
}

// ---------- service dispatchers: pick the provider per service ----------
async function mailUnread(store, user) { return providerFor(user, "mail") === "microsoft" ? msMailList(store, user, true) : unreadMessages(store, user); }
async function mailHighlights(store, user) { return providerFor(user, "mail") === "microsoft" ? msMailList(store, user, false) : inboxHighlights(store, user); }
async function mailFull(store, user, id) { return providerFor(user, "mail") === "microsoft" ? msGetFullMessage(store, user, id) : getFullMessage(store, user, id); }
async function mailMarkRead(store, user, id) { return providerFor(user, "mail") === "microsoft" ? msMarkRead(store, user, id) : markRead(store, user, id); }
async function mailReply(store, user, msg, text) { return providerFor(user, "mail") === "microsoft" ? msSendReply(store, user, msg, text) : sendGmailReply(store, user, msg, text); }
function emailSignature(user) {
  const s = user.signature || {};
  if (!s.enabled) return "";
  const bits = [(s.name || user.name || "").trim(), (s.phone || "").trim(), (s.brokerage || "").trim()].filter(Boolean);
  return bits.length ? "\n\n--\n" + bits.join("\n") : "";
}
async function mailSendNew(store, user, to, subject, text) { const body = String(text || "") + emailSignature(user); return providerFor(user, "mail") === "microsoft" ? msSendNew(store, user, to, subject, body) : sendGmailNew(store, user, to, subject, body); }
async function calToday(store, user) { return providerFor(user, "calendar") === "microsoft" ? msTodayEvents(store, user) : todayEvents(store, user); }
async function calMonth(store, user, y, mo) { return providerFor(user, "calendar") === "microsoft" ? msMonthEvents(store, user, y, mo) : monthEvents(store, user, y, mo); }
async function calEventsOnDay(store, user, day) { return providerFor(user, "calendar") === "microsoft" ? msEventsOnDay(store, user, day) : eventsOnDay(store, user, day); }
async function calAdd(store, user, ev) { return providerFor(user, "calendar") === "microsoft" ? msAddCalendarEvent(store, user, ev) : addCalendarEvent(store, user, ev); }
async function calDelete(store, user, id) { return providerFor(user, "calendar") === "microsoft" ? msDeleteCalendarEvent(store, user, id) : deleteCalendarEvent(store, user, id); }
async function filesList(store, user, q) { return providerFor(user, "files") === "microsoft" ? msDriveFiles(store, user, q) : driveFiles(store, user, q); }

// ---------- AI suggested replies (bring your own key) ----------
const AI_MODEL = process.env.AI_MODEL || "claude-haiku-4-5";

async function getFullMessage(store, user, id) {
  const msg = await googleGet(store, user, `https://gmail.googleapis.com/gmail/v1/users/me/messages/${id}?format=full`);
  const headers = Object.fromEntries((msg.payload?.headers || []).map((h) => [h.name.toLowerCase(), h.value]));
  return {
    id: msg.id,
    threadId: msg.threadId,
    from: headers["from"] || "",
    subject: headers["subject"] || "(no subject)",
    messageId: headers["message-id"] || "",
    body: extractTextBody(msg).replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim().slice(0, 6000),
  };
}

async function aiSuggestReply(user, msg) {
  const system = [
    "You help a real estate agent answer email. Read the email and produce two things:",
    "1. action: one short plain sentence naming what the sender wants and the suggested next move.",
    "2. draft: a ready to send reply in the agent's voice. Short, warm, professional, first person. No placeholders. Do not invent facts, dates, prices, documents, or attachments the email does not support. If something is unknown, the draft should say the agent will check and follow up. Sign off with the agent's first name.",
    'Reply with only a JSON object: {"action": "...", "draft": "..."}',
  ].join("\n");
  const content = `The agent is ${user.name || "the agent"}, a real estate agent.\n\nEmail to answer:\nFrom: ${msg.from}\nSubject: ${msg.subject}\n\n${msg.body}`;
  const r = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "x-api-key": user.ai_key, "anthropic-version": "2023-06-01", "Content-Type": "application/json" },
    signal: AbortSignal.timeout(30000),
    body: JSON.stringify({ model: user.prefs && user.prefs.ai_model === "smart" ? "claude-sonnet-4-5" : AI_MODEL, max_tokens: 700, system, messages: [{ role: "user", content }] }),
  });
  if (!r.ok) throw new Error(`ai ${r.status}: ${(await r.text()).slice(0, 200)}`);
  const data = await r.json();
  const text = (data.content || []).map((b) => b.text || "").join("").trim();
  try {
    const parsed = JSON.parse(text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1));
    return { action: String(parsed.action || ""), draft: String(parsed.draft || "") };
  } catch {
    return { action: "", draft: text };
  }
}

async function unreadMessages(store, user) {
  const list = await googleGet(store, user, "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=50&q=" + encodeURIComponent("is:unread -in:spam -in:trash"));
  const msgs = await Promise.all((list.messages || []).map((m) =>
    googleGet(store, user, `https://gmail.googleapis.com/gmail/v1/users/me/messages/${m.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date&metadataHeaders=List-Unsubscribe&metadataHeaders=Precedence&metadataHeaders=X-Campaign&metadataHeaders=X-Mailer&metadataHeaders=List-Id`).catch(() => null)
  ));
  const out = [];
  for (const msg of msgs) {
    if (!msg) continue;
    const headers = Object.fromEntries((msg.payload?.headers || []).map((h) => [h.name, h.value]));
    out.push({ id: msg.id, from: headers.From || "", subject: headers.Subject || "(no subject)", date: headers.Date || "", unread: true, snippet: msg.snippet || "", labels: msg.labelIds || [], headers: Object.fromEntries(Object.entries(headers).map(([k,v]) => [k.toLowerCase(), v])) });
  }
  return out;
}

async function markRead(store, user, id) {
  return googlePost(store, user, `https://gmail.googleapis.com/gmail/v1/users/me/messages/${id}/modify`, { removeLabelIds: ["UNREAD"] });
}

async function driveFiles(store, user, q) {
  const params = new URLSearchParams({
    pageSize: "20",
    orderBy: "modifiedTime desc",
    fields: "files(id,name,mimeType,modifiedTime,webViewLink)",
    q: q ? `name contains '${q.replace(/'/g, "\\'")}' and trashed = false` : "trashed = false",
  });
  const data = await googleGet(store, user, `https://www.googleapis.com/drive/v3/files?${params}`);
  return data.files || [];
}

// ---- Web push (device notifications) ----
// The app generates and keeps its own VAPID key pair in the data store, so
// no key ever travels through chat, code, or a dashboard. Sending uses the
// standard Web Push protocol (RFC 8291) with Node's built-in crypto only.
const SW_CODE = `
self.addEventListener('push', (event) => {
  var data = { title: 'Agent Assistant', body: '', url: '/app' };
  try { var j = event.data.json(); for (var k in j) data[k] = j[k]; } catch (e) {}
  event.waitUntil(self.registration.showNotification(data.title, { body: data.body, data: { url: data.url } }));
});
self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  var url = (event.notification.data && event.notification.data.url) || '/app';
  event.waitUntil(clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function(list) {
    for (var i = 0; i < list.length; i++) {
      if (list[i].url.indexOf('/app') !== -1) { list[i].focus(); return list[i].navigate(url); }
    }
    return clients.openWindow(url);
  }));
});
`;

function ensureVapid(store) {
  if (store.vapid && store.vapid.pub && store.vapid.priv) return store.vapid;
  const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = pair.publicKey.export({ format: "jwk" });
  const pub = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]).toString("base64url");
  const priv = pair.privateKey.export({ format: "pem", type: "pkcs8" });
  store.vapid = { pub, priv };
  saveStore(store);
  return store.vapid;
}

function vapidJwt(vapid, audience) {
  const header = Buffer.from(JSON.stringify({ typ: "JWT", alg: "ES256" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ aud: audience, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: "mailto:jordanhess.realtor@gmail.com" })).toString("base64url");
  const input = `${header}.${payload}`;
  const sig = crypto.sign("sha256", Buffer.from(input), { key: vapid.priv, dsaEncoding: "ieee-p1363" });
  return `${input}.${sig.toString("base64url")}`;
}

async function webPushSend(store, sub, payloadObj) {
  const vapid = ensureVapid(store);
  const uaPublic = Buffer.from(sub.keys.p256dh, "base64url");
  const authSecret = Buffer.from(sub.keys.auth, "base64url");
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  const asPublic = ecdh.getPublicKey();
  const shared = ecdh.computeSecret(uaPublic);
  const ikm = Buffer.from(crypto.hkdfSync("sha256", shared, authSecret, Buffer.concat([Buffer.from("WebPush: info\0", "utf8"), uaPublic, asPublic]), 32));
  const salt = crypto.randomBytes(16);
  const cek = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0", "utf8"), 16));
  const nonce = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0", "utf8"), 12));
  const plainBody = Buffer.concat([Buffer.from(JSON.stringify(payloadObj), "utf8"), Buffer.from([2])]);
  const cipher = crypto.createCipheriv("aes-128-gcm", cek, nonce);
  const encrypted = Buffer.concat([cipher.update(plainBody), cipher.final(), cipher.getAuthTag()]);
  const rs = Buffer.alloc(4);
  rs.writeUInt32BE(4096);
  const record = Buffer.concat([salt, rs, Buffer.from([asPublic.length]), asPublic, encrypted]);
  const endpoint = new URL(sub.endpoint);
  const jwt = vapidJwt(vapid, endpoint.origin);
  const r = await fetch(sub.endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Encoding": "aes128gcm",
      TTL: "86400",
      Authorization: `vapid t=${jwt}, k=${vapid.pub}`,
    },
    body: record,
    signal: AbortSignal.timeout(10000),
  });
  return r.status;
}

function oooWindow(user) {
  const o = user.ooo;
  if (!o || !o.enabled || !o.start_date || !o.end_date) return null;
  try {
    const startMs = new Date(wallToInstant(DEFAULT_TZ, o.start_date, o.start_time || "00:00")).getTime();
    const endMs = new Date(wallToInstant(DEFAULT_TZ, o.end_date, o.end_time || "23:59")).getTime();
    if (isNaN(startMs) || isNaN(endMs) || endMs < startMs) return null;
    return { startMs, endMs, key: `${o.start_date}T${o.start_time || "00:00"}` };
  } catch { return null; }
}

// While the user's out of office window is active, reply once per sender
// with their message. Skips automated mail, list mail, and the user themself.
async function oooPass(store, user, win, now) {
  const ooo = user.ooo;
  if (!ooo.message) return;
  user.ooo_replied = user.ooo_replied || {};
  const replied = new Set(user.ooo_replied[win.key] || []);
  const list = await googleGet(store, user, "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=25&q=" + encodeURIComponent("in:inbox newer_than:2d"));
  let sent = 0;
  for (const m of list.messages || []) {
    if (sent >= 10) break;
    const meta = await googleGet(store, user, `https://gmail.googleapis.com/gmail/v1/users/me/messages/${m.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=List-Unsubscribe&metadataHeaders=Precedence`).catch(() => null);
    if (!meta) continue;
    const arrived = Number(meta.internalDate || 0);
    if (!arrived || arrived < win.startMs || arrived > now) continue;
    const headers = Object.fromEntries((meta.payload?.headers || []).map((h) => [h.name.toLowerCase(), h.value]));
    const from = headers["from"] || "";
    if (AUTOMATED_FROM.test(from)) continue;
    if (headers["list-unsubscribe"] || /bulk|list/i.test(headers["precedence"] || "")) continue;
    const emailM = from.match(/<([^>]+)>/) || from.match(/([\w.+-]+@[\w-]+\.[\w.]+)/);
    const senderEmail = (emailM ? emailM[1] : "").toLowerCase();
    if (!senderEmail || senderEmail === (user.email || "").toLowerCase()) continue;
    if (replied.has(senderEmail)) continue;
    const full = await mailFull(store, user, m.id).catch(() => null);
    if (!full) continue;
    await mailReply(store, user, full, ooo.message);
    replied.add(senderEmail);
    sent++;
  }
  user.ooo_replied[win.key] = [...replied];
}


// ---------- deals and money ----------
function dealsOf(user) { if (!Array.isArray(user.deals)) user.deals = []; return user.deals; }
function moneyFmt(n) { const v = Number(n) || 0; return "$" + v.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 }); }
function flexPct(price) { if (price >= 300000) return 40; if (price >= 225000) return 35; if (price >= 150000) return 30; if (price >= 75000) return 25; return 15; }
function userSplit(user) { const v = parseFloat(user.prefs && user.prefs.split_pct); return isFinite(v) && v >= 0 ? v : 26.5; }
function userRate(user) { const v = parseFloat(user.prefs && user.prefs.commission_rate); return isFinite(v) && v >= 0 ? v : 2.4; }
function dealMath(user, d) {
  const price = Number(d.price) || 0;
  const rate = d.rate === "" || d.rate == null ? userRate(user) : Number(d.rate) || 0;
  const split = d.split === "" || d.split == null ? userSplit(user) : Number(d.split) || 0;
  const gross = price * rate / 100;
  const refPct = d.ref_mode === "flex" ? flexPct(price) : d.ref_mode === "custom" ? Number(d.ref_pct) || 0 : 0;
  const refFee = gross * refPct / 100;
  const flat = Number(d.flat_deductions) || 0;
  const net = gross - refFee - flat;
  const share = net * split / 100;
  return { price, rate, split, gross, refPct, refFee, flat, net, share, tax: share * 0.30 };
}
const DEAL_MILESTONES = [["inspection_date", "Inspection deadline"], ["appraisal_date", "Appraisal"], ["clear_to_close_date", "Clear to close"], ["closing_date", "Closing"]];
function dealDueSoon(user, days) {
  const out = [];
  const today = new Date().toLocaleDateString("en-CA", { timeZone: DEFAULT_TZ });
  const limit = new Date(Date.now() + days * 86400000).toLocaleDateString("en-CA", { timeZone: DEFAULT_TZ });
  for (const d of dealsOf(user)) {
    if (d.status === "closed") continue;
    for (const [key, label] of DEAL_MILESTONES) {
      const date = d[key] || "";
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) continue;
      if ((d.checklist_done || {})[key]) continue;
      if (date <= limit) out.push({ deal: d, key, label, date, overdue: date < today });
    }
  }
  return out.sort((a, b) => a.date.localeCompare(b.date));
}
function readDealForm(user, body, existing) {
  const num = (n) => { const v = parseFloat(String(body.get(n) || "").replace(/[$,]/g, "")); return isFinite(v) ? v : 0; };
  const date = (n) => { const v = (body.get(n) || "").trim(); return /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : ""; };
  const contactId = (body.get("contact_id") || "").trim();
  const contact = contactsOf(user).find((c) => c.id === contactId);
  return {
    id: existing ? existing.id : crypto.randomUUID(),
    contact_id: contact ? contact.id : "",
    client_name: contact ? contact.name : (body.get("client_name") || "").trim(),
    property: (body.get("property") || "").trim(),
    price: num("price"),
    rate: body.get("rate") === "" || body.get("rate") == null ? "" : num("rate"),
    split: body.get("split") === "" || body.get("split") == null ? "" : num("split"),
    ref_mode: ["none", "flex", "custom"].includes(body.get("ref_mode")) ? body.get("ref_mode") : "none",
    ref_pct: num("ref_pct"),
    flat_deductions: num("flat_deductions"),
    status: body.get("status") === "closed" ? "closed" : "open",
    inspection_date: date("inspection_date"),
    appraisal_date: date("appraisal_date"),
    clear_to_close_date: date("clear_to_close_date"),
    closing_date: date("closing_date"),
    checklist_done: existing ? (existing.checklist_done || {}) : {},
    inspection_cal: existing ? (existing.inspection_cal || null) : null,
    inspection_source: existing ? (existing.inspection_source || "") : "",
    created_at: existing ? existing.created_at : new Date().toISOString(),
  };
}

// ---------- inspection deadline calendar sync ----------
// Jordan, Dec 16, 2026: an inspection deadline on a deal automatically lands
// on the connected calendar as an all-day event. Default on, Settings toggle
// prefs.inspection_calendar. The app only ever touches the event it created
// (tracked on the deal as inspection_cal). Clearing the date, deleting the
// deal, or marking it closed removes that event. Turning the toggle off
// pauses future sync and leaves existing events alone.
const INSPECTION_MARKER = "Inspection deadline added by Agent Assistant";
function inspectionCalendarOn(user) { return !user.prefs || user.prefs.inspection_calendar !== false; }
function inspectionTitle(deal) {
  const where = (deal.property || "").trim() || "property to be named";
  const who = (deal.client_name || "").trim();
  return `Inspection Contingency Due: ${where}${who ? ` (${who})` : ""}`;
}
async function calDeleteFrom(store, user, provider, id) {
  if (!id) return;
  if (provider === "microsoft") return msDeleteCalendarEvent(store, user, id);
  return deleteCalendarEvent(store, user, id);
}
async function syncInspectionDeadline(store, user, deal, opts = {}) {
  const prev = deal.inspection_cal || null;
  const setState = (state) => { deal.inspection_cal = state; return state; };
  const removePrev = async () => {
    if (prev && prev.event_id) await calDeleteFrom(store, user, prev.provider, prev.event_id).catch(() => {});
  };
  if (!inspectionCalendarOn(user)) {
    return setState({ ...(prev || {}), status: "paused", note: "Calendar sync is off in Settings. Existing calendar events were left alone.", updated_at: new Date().toISOString() });
  }
  const date = deal.inspection_date || "";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || deal.status === "closed") {
    await removePrev();
    return setState({ status: deal.status === "closed" && date ? "removed_closed" : "none", note: deal.status === "closed" && date ? "Deal is closed, so the app removed its inspection deadline event." : "", updated_at: new Date().toISOString() });
  }
  const provider = providerFor(user, "calendar");
  if (!provider) {
    return setState({ status: "no_calendar", date, note: "Connect Google or Microsoft on the Connections page and this deadline will be added to that calendar automatically.", updated_at: new Date().toISOString() });
  }
  const title = inspectionTitle(deal);
  try {
    if (prev && prev.event_id && prev.provider === provider && prev.date === date && prev.title === title && !opts.verify) {
      return setState({ ...prev, status: "synced", note: `On your ${provider === "microsoft" ? "Outlook" : "Google"} calendar as an all-day event.`, updated_at: new Date().toISOString() });
    }
    // Duplicate guard: look at that day first. An exact title match is adopted
    // instead of creating a second event.
    const [y, mo, d] = date.split("-").map(Number);
    const dayEvents = await calEventsOnDay(store, user, { year: y, month: mo - 1, day: d }).catch(() => null);
    if (dayEvents) {
      const existing = dayEvents.find((ev) => (ev.summary || "") === title && (ev.start?.date === date || String(ev.start?.dateTime || "").startsWith(date)));
      if (existing) {
        if (prev && prev.event_id && prev.event_id !== existing.id) await removePrev();
        return setState({ event_id: existing.id, provider, date, title, status: "synced", note: `On your ${provider === "microsoft" ? "Outlook" : "Google"} calendar as an all-day event.`, updated_at: new Date().toISOString() });
      }
    }
    if (prev && prev.event_id) await removePrev();
    const created = await calAdd(store, user, {
      title,
      date,
      location: (deal.property || "").trim(),
      description: [
        deal.client_name ? `Client: ${deal.client_name}` : "",
        deal.property ? `Property: ${deal.property}` : "",
        deal.inspection_source ? `Source: ${deal.inspection_source}` : "Source: inspection deadline entered on the deal in Agent Assistant.",
        `${INSPECTION_MARKER}. Edit the date on the deal and this event moves with it.`,
      ].filter(Boolean).join("\n"),
    });
    return setState({ event_id: created && created.id ? created.id : "", provider, date, title, status: "synced", note: `Added to your ${provider === "microsoft" ? "Outlook" : "Google"} calendar as an all-day event.`, updated_at: new Date().toISOString() });
  } catch (e) {
    return setState({ ...(prev || {}), status: "error", date, title, note: "Could not reach your calendar just now. The deadline is saved on the deal and the app will retry.", updated_at: new Date().toISOString() });
  }
}
async function syncAllInspectionDeadlines(store, user, opts = {}) {
  if (!inspectionCalendarOn(user)) return;
  const today = new Date().toLocaleDateString("en-CA", { timeZone: DEFAULT_TZ });
  for (const deal of dealsOf(user)) {
    if (opts.verify && deal.inspection_date && deal.inspection_date < today && deal.inspection_cal && deal.inspection_cal.status === "synced") continue;
    if (deal.inspection_date || (deal.inspection_cal && deal.inspection_cal.event_id)) {
      await syncInspectionDeadline(store, user, deal, opts).catch(() => {});
    }
  }
}
function inspectionCalLine(deal) {
  if (!deal.inspection_date) return "";
  const st = deal.inspection_cal || {};
  if (st.status === "synced") return `📅 Inspection deadline is on your calendar for ${deal.inspection_date}.`;
  if (st.status === "no_calendar") return `📅 Inspection deadline ${deal.inspection_date} is saved. Connect a calendar and it will be added automatically.`;
  if (st.status === "paused") return `📅 Inspection deadline ${deal.inspection_date} is saved. Calendar sync is off in Settings.`;
  if (st.status === "error") return `📅 Inspection deadline ${deal.inspection_date} is saved. Calendar could not be reached, the app will retry.`;
  return `📅 Inspection deadline ${deal.inspection_date} will be added to your connected calendar.`;
}

// INSPECTION_PARSE_START
// Explicit inspection deadline detection. A generic inspection mention never
// counts. Either the email states a deadline date outright, or it states a
// final acceptance date plus an inspection period in days, which is simple
// date math shown as evidence. Anything thinner is left alone.
function parseInspectionDeadline(input) {
  const subject = String(input.subject || "");
  const body = String(input.body || input.snippet || "");
  const text = `${subject}\n${body}`;
  const MONTHS = { january:0, february:1, march:2, april:3, may:4, june:5, july:6, august:7, september:8, october:9, november:10, december:11, jan:0, feb:1, mar:2, apr:3, jun:5, jul:6, aug:7, sep:8, sept:8, oct:9, nov:10, dec:11 };
  const iso = (y, m, d) => {
    const dt = new Date(Date.UTC(y, m, d));
    if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m || dt.getUTCDate() !== d) return "";
    return dt.toISOString().slice(0, 10);
  };
  const findDate = (chunk) => {
    let m = chunk.match(/\b(\d{4})-(\d{1,2})-(\d{1,2})\b/);
    if (m) return iso(+m[1], +m[2] - 1, +m[3]);
    m = chunk.match(/\b(\d{1,2})\/(\d{1,2})\/(\d{4})\b/);
    if (m) return iso(+m[3], +m[1] - 1, +m[2]);
    m = chunk.match(/\b(January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b/i);
    if (m) return iso(+m[3], MONTHS[m[1].toLowerCase()], +m[2]);
    return "";
  };
  const sentences = text.split(/(?<=[.!?])\s+|\n+/).map((x) => x.trim()).filter(Boolean);
  for (const sentence of sentences) {
    if (!/inspection/i.test(sentence)) continue;
    if (!/(deadline|contingency|due|expires?|expiring|ends?|by|before|no later than)/i.test(sentence)) continue;
    if (/(scheduled|appointment|inspector will|inspection is on|inspection at)/i.test(sentence) && !/(deadline|contingency|due|expires?)/i.test(sentence)) continue;
    const date = findDate(sentence);
    if (date) return { date, evidence: sentence.replace(/\s+/g, " ").slice(0, 240), calculated: false };
  }
  const faSentence = sentences.find((x) => /final acceptance/i.test(x) && findDate(x));
  const periodSentence = sentences.find((x) => /inspection/i.test(x) && /\b(\d{1,2})\s*(calendar\s*)?days?\b/i.test(x));
  if (faSentence && periodSentence) {
    const fa = findDate(faSentence);
    const days = Number((periodSentence.match(/\b(\d{1,2})\s*(calendar\s*)?days?\b/i) || [])[1]);
    if (fa && days > 0 && days <= 60) {
      const dt = new Date(`${fa}T00:00:00Z`);
      dt.setUTCDate(dt.getUTCDate() + days);
      return { date: dt.toISOString().slice(0, 10), evidence: `Final acceptance ${fa} plus a ${days} day inspection period. ${periodSentence.replace(/\s+/g, " ").slice(0, 160)}`, calculated: true };
    }
  }
  return null;
}
function inspectionDealMatches(user, input) {
  const hay = `${input.subject || ""}\n${input.body || input.snippet || ""}`.toLowerCase();
  const norm = (x) => String(x || "").toLowerCase().replace(/[^a-z0-9 ]/g, " ").replace(/\s+/g, " ").trim();
  const hayN = norm(hay);
  return dealsOf(user).filter((deal) => {
    if (deal.status === "closed") return false;
    const prop = norm(String(deal.property || "").split(",")[0]);
    const street = prop.split(" ").slice(0, 5).join(" ");
    const client = norm(deal.client_name);
    const propHit = street.length >= 6 && /\d/.test(street) && hayN.includes(street);
    const clientHit = client.length >= 5 && client.includes(" ") && hayN.includes(client);
    return propHit || clientHit;
  });
}
// INSPECTION_PARSE_END
async function detectInspectionDeadline(store, user, entry, fetchBody) {
  const quickText = `${entry.subject || ""} ${entry.snippet || ""}`;
  if (!/inspection|final acceptance/i.test(quickText)) return null;
  user.inspection_seen = user.inspection_seen || {};
  if (user.inspection_seen[entry.id]) return null;
  const bodyText = await fetchBody(entry.id).catch(() => "");
  const parsed = parseInspectionDeadline({ subject: entry.subject, body: bodyText || entry.snippet });
  user.inspection_seen[entry.id] = new Date().toISOString();
  if (!parsed) return null;
  const matches = inspectionDealMatches(user, { subject: entry.subject, body: bodyText || entry.snippet });
  if (matches.length === 1 && (!matches[0].inspection_date || matches[0].inspection_date === parsed.date)) {
    const deal = matches[0];
    deal.inspection_date = parsed.date;
    deal.inspection_source = `Email from ${entry.from || "unknown sender"}: ${parsed.evidence}`;
    const state = await syncInspectionDeadline(store, user, deal);
    return { kind: "auto", deal, parsed, state };
  }
  user.inspection_suggestions = user.inspection_suggestions || [];
  if (!user.inspection_suggestions.some((x) => x.msg_id === entry.id)) {
    user.inspection_suggestions.push({
      id: crypto.randomUUID(), msg_id: entry.id, status: "pending", created_at: new Date().toISOString(),
      from: entry.from || "", subject: entry.subject || "", date: parsed.date, evidence: parsed.evidence,
      calculated: !!parsed.calculated,
      why: matches.length > 1 ? "More than one open deal matches this email, so nothing was changed."
        : matches.length === 1 ? "This deal already has a different inspection date, so nothing was overwritten."
        : "No open deal clearly matches this email, so nothing was changed.",
      deal_id: matches.length === 1 ? matches[0].id : "",
    });
  }
  return { kind: "suggestion", parsed };
}

// ---------- showing day card ----------
function showingInfo(user, ev) {
  const summary = ev.summary || "";
  const desc = ev.description || "";
  const isShowing = /^showing:/i.test(summary) || desc.includes(DETAIL_MARKER) || /\b(lockbox|combination|access code)\b/i.test(desc);
  if (!isShowing) return null;
  const line = (re) => { const m = desc.match(re); return m ? m[1].trim() : ""; };
  const address = ev.location || summary.replace(/^showing:\s*/i, "").replace(/\s*\([^)]*\)\s*$/, "").trim();
  const buyer = line(/^Buyer:\s*(.+)$/m) || ((summary.match(/\(([^)]+)\)\s*$/) || [])[1] || "");
  const lock = line(/^Lockbox:\s*(.+)$/m) || line(/^Access:\s*(.+)$/m);
  const directions = line(/^Directions:\s*(.+)$/m);
  const notes = line(/^Notes:\s*(.+)$/m);
  const key = `${summary}|${ev.start?.dateTime || ev.start?.date || ""}`;
  const savedAccess = (user.showing_access || {})[key] || "";
  return { ev, address, buyer, lock: lock || savedAccess, hasSavedAccess: !!savedAccess, directions, notes, key };
}
// Calendar is the source of truth for Today's showings. ShowingTime email
// candidates are only a backup for today when the calendar has no matching
// event (for example the auto-add failed), deduped by street + start time.
function todaysShowings(user, events, nowMs, opts) {
  const dayKey = briefDayKey(nowMs);
  const cal = briefEventsForDay(events || [], dayKey).map((ev) => showingInfo(user, ev)).filter(Boolean);
  const street = (a) => String(a || "").split(",")[0].toLowerCase().replace(/[^a-z0-9 ]/g, " ").replace(/\s+/g, " ").trim();
  const mins = (ev) => { const t = ev && ev.start && ev.start.dateTime ? new Date(ev.start.dateTime).getTime() : NaN; return isNaN(t) ? "" : String(Math.round(t / 60000)); };
  const seen = new Set(cal.map((sh) => street(sh.address) + "|" + mins(sh.ev)));
  const seenStreet = new Set(cal.map((sh) => street(sh.address)));
  // If a calendar is connected and read fresh, it alone decides: deleting
  // the event there removes the showing here, email must not resurrect it.
  // Email backup only fills in when there is no calendar to follow.
  if (opts && opts.calendarTruth) return cal.sort((a, b) => new Date(a.ev.start.dateTime || 0) - new Date(b.ev.start.dateTime || 0));
  for (const c of user.candidates || []) {
    if (c.kind !== "showing" || c.status !== "auto_added" || c.date !== dayKey || !c.time) continue;
    const title = String(c.title || "");
    const address = title.replace(/^showing:\s*/i, "").replace(/\s*\([^)]*\)\s*$/, "").trim();
    if (!address || seenStreet.has(street(address))) continue;
    const ev = { summary: title, location: address, description: DETAIL_MARKER + " from the ShowingTime confirmation email.", start: { dateTime: wallToInstant(DEFAULT_TZ, c.date, c.time) }, end: { dateTime: wallToInstant(DEFAULT_TZ, c.date, c.time) } };
    const key = street(address) + "|" + mins(ev);
    if (seen.has(key)) continue;
    seen.add(key); seenStreet.add(street(address));
    const sh = showingInfo(user, ev);
    if (sh) cal.push({ ...sh, fromEmail: true });
  }
  return cal.sort((a, b) => new Date(a.ev.start.dateTime || 0) - new Date(b.ev.start.dateTime || 0));
}
function overlapPairs(events) {
  const timed = events.filter((ev) => ev.start?.dateTime && ev.end?.dateTime)
    .map((ev) => ({ ev, s: new Date(ev.start.dateTime).getTime(), e: new Date(ev.end.dateTime).getTime() }))
    .filter((x) => isFinite(x.s) && isFinite(x.e) && x.e > x.s)
    .sort((a, b) => a.s - b.s);
  const out = [];
  for (let i = 0; i < timed.length; i++) {
    for (let j = i + 1; j < timed.length; j++) {
      if (timed[j].s >= timed[i].e) break;
      out.push([timed[i].ev, timed[j].ev]);
    }
  }
  return out;
}


// ---------- Daily Brief ----------
// Jordan, Dec 16, 2026: one easy page for the day ahead. It always computes
// the current local day fresh on load, so it resets at midnight on its own
// and never shows yesterday. No AI needed.
// BRIEF_START
function briefDayKey(nowMs, tz) {
  return new Date(nowMs == null ? Date.now() : nowMs).toLocaleDateString("en-CA", { timeZone: tz || DEFAULT_TZ });
}
function briefShiftDay(dayKey, days) {
  const d = new Date(dayKey + "T12:00:00Z");
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}
function briefEventDay(ev, tz) {
  if (ev && ev.start && ev.start.date) return String(ev.start.date).slice(0, 10);
  if (ev && ev.start && ev.start.dateTime) return briefDayKey(new Date(ev.start.dateTime).getTime(), tz);
  return "";
}
function briefEventsForDay(events, dayKey, tz) {
  return (events || []).filter((ev) => {
    if (ev && ev.start && ev.start.date) {
      const end = ev.end && ev.end.date ? String(ev.end.date).slice(0, 10) : briefShiftDay(String(ev.start.date).slice(0, 10), 1);
      return String(ev.start.date).slice(0, 10) <= dayKey && dayKey < end;
    }
    return briefEventDay(ev, tz) === dayKey;
  }).sort((a, b) => {
    const at = a.start && a.start.dateTime ? new Date(a.start.dateTime).getTime() : -1;
    const bt = b.start && b.start.dateTime ? new Date(b.start.dateTime).getTime() : -1;
    return at - bt;
  });
}
function briefGaps(events) {
  const timed = (events || []).filter((ev) => ev.start && ev.start.dateTime && ev.end && ev.end.dateTime)
    .map((ev) => ({ s: new Date(ev.start.dateTime).getTime(), e: new Date(ev.end.dateTime).getTime() }))
    .filter((x) => isFinite(x.s) && isFinite(x.e) && x.e > x.s).sort((a, b) => a.s - b.s);
  const gaps = [];
  let busyUntil = null;
  for (const x of timed) {
    if (busyUntil != null && x.s - busyUntil >= 45 * 60000) gaps.push({ from: busyUntil, to: x.s, mins: Math.round((x.s - busyUntil) / 60000) });
    busyUntil = busyUntil == null ? x.e : Math.max(busyUntil, x.e);
  }
  return gaps;
}
function briefGapLabel(mins) {
  if (mins < 60) return mins + " min free";
  const h = Math.floor(mins / 60), m = mins % 60;
  return h + " hr" + (m ? " " + m + " min" : "") + " free";
}
function cleanAllDayTitle(t) {
  return String(t || "(no title)").replace(/\s*::\s*/g, ": ").replace(/\s+/g, " ").replace(/\s+:/g, ":").trim();
}
function dedupeAllDay(events) {
  const seen = new Set(), out = [];
  for (const ev of events || []) {
    const title = cleanAllDayTitle(ev && ev.summary);
    const keyTitle = title.toLowerCase().replace(/\b(deadline|due)\b/g, "").replace(/[^a-z0-9]+/g, " ").trim();
    const date = ev && ev.start && ev.start.date ? String(ev.start.date).slice(0, 10) : "";
    const key = date + "|" + keyTitle;
    if (seen.has(key)) continue;
    seen.add(key); out.push({ ...ev, summary: title });
  }
  return out;
}
// BRIEF_END

// ---------- Next 4 hours forecast ----------
// Jordan, Dec 16, 2026: quick glance at the next 4 hours from the exact
// moment the home page is opened, rolling forward every hour.
// FORECAST_START
function forecastWindow(events, nowMs) {
  const start = nowMs == null ? Date.now() : nowMs;
  const end = start + 4 * 3600000;
  const timed = [], allDay = [];
  for (const ev of events || []) {
    if (ev && ev.start && ev.start.dateTime) {
      const s = new Date(ev.start.dateTime).getTime();
      const e = ev.end && ev.end.dateTime ? new Date(ev.end.dateTime).getTime() : s + 3600000;
      if (isFinite(s) && isFinite(e) && e > start && s < end) timed.push({ ev, s, e, now: s <= start });
    } else if (ev && ev.start && ev.start.date) {
      const day = briefDayKey(start);
      const endDay = briefDayKey(end);
      const evEnd = ev.end && ev.end.date ? String(ev.end.date).slice(0, 10) : briefShiftDay(String(ev.start.date).slice(0, 10), 1);
      if (String(ev.start.date).slice(0, 10) <= endDay && day < evEnd) allDay.push(ev);
    }
  }
  timed.sort((a, b) => a.s - b.s);
  const gaps = [];
  let busyUntil = start;
  for (const x of timed) {
    const from = Math.max(busyUntil, start), to = Math.min(x.s, end);
    if (to - from >= 30 * 60000) gaps.push({ from, to, mins: Math.round((to - from) / 60000), before: x.ev });
    busyUntil = Math.max(busyUntil, Math.min(x.e, end));
  }
  if (end - busyUntil >= 30 * 60000) gaps.push({ from: busyUntil, to: end, mins: Math.round((end - busyUntil) / 60000), before: null });
  const nextAfter = (events || []).filter((ev) => ev && ev.start && ev.start.dateTime)
    .map((ev) => ({ ev, s: new Date(ev.start.dateTime).getTime() }))
    .filter((x) => isFinite(x.s) && x.s >= end).sort((a, b) => a.s - b.s)[0] || null;
  return { start, end, timed, allDay, gaps, nextAfter };
}
// FORECAST_END

// ---------- automatic lead detection ----------
// LEAD_PARSE_START
function parseLeadAlert(input) {
  const from = String(input.from || "");
  const subject = String(input.subject || "");
  const body = String(input.body || input.snippet || "");
  const hay = `${from} ${subject}`.toLowerCase();
  let source = "";
  if (/zillow/.test(hay)) source = "Zillow";
  else if (/realtor\.com/.test(hay)) source = "Realtor.com";
  else if (/homes\.com/.test(hay)) source = "Homes.com";
  else if (/follow\s*up\s*boss|followupboss/.test(hay)) source = "FollowUpBoss";
  else if (/sierra\s*interactive|sierrainteractive|northernmnre/.test(hay)) source = "Sierra Interactive";
  else return null;
  const text = `${subject}\n${body}`;
  // Digest emails list several people. Never auto-add from them: a name from
  // one line must not pick up another person's email or phone further down.
  if (/hot\s*sheet/i.test(text)) return null;
  if (/latest activity/i.test(text) && /new leads/i.test(text)) return null;
  if (/\b(daily|weekly|morning)\s+(digest|summary|recap)\b/i.test(subject)) return null;
  const looksLead = /new lead|lead alert|new contact|inquiry|interested in|requested (a )?(tour|showing|info)|contact request|someone contacted|new inquiry/i.test(text)
    || /\b(name|email|phone)\s*:/i.test(body);
  if (!looksLead) return null;
  const clean = (s) => String(s || "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().replace(/[.,;]+$/, "");
  const grab = (res) => { for (const re of res) { const m = text.match(re); if (m && clean(m[1])) return clean(m[1]); } return ""; };
  const labeledName = grab([
    /(?:^|[\n·|]|\s)(?:lead\s+)?name\s*:\s*([A-Za-z][A-Za-z'’.-]+(?:[ \t]+[A-Za-z][A-Za-z'’.-]+){0,3})/i,
    /(?:^|[\n·|]|\s)contact\s*:\s*([A-Za-z][A-Za-z'’.-]+(?:[ \t]+[A-Za-z][A-Za-z'’.-]+){0,3})/i,
  ]);
  let name = grab([
    /(?:^|[\n·|]|\s)(?:lead\s+)?name\s*:\s*([A-Za-z][A-Za-z'’.-]+(?:[ \t]+[A-Za-z][A-Za-z'’.-]+){0,3})/i,
    /(?:^|[\n·|]|\s)contact\s*:\s*([A-Za-z][A-Za-z'’.-]+(?:[ \t]+[A-Za-z][A-Za-z'’.-]+){0,3})/i,
    /[Nn]ew lead[:\-]?\s+([A-Z][a-z'’.-]+(?:[ \t]+[A-Z][a-z'’.-]+){1,3})/,
    /([A-Z][a-z'’.-]+(?:[ \t]+[A-Z][a-z'’.-]+){1,3})\s+(?:is interested|requested|contacted you|sent you)/,
    /(?:[Ff]rom|[Bb]y)\s+([A-Z][a-z'’.-]+(?:[ \t]+[A-Z][a-z'’.-]+){1,3})\b/,
  ]);
  name = name.replace(/[ \t]+(email|phone|cell|mobile|property|address|name|contact)$/i, "").trim();
  const labeledNameClean = labeledName.replace(/[ \t]+(email|phone|cell|mobile|property|address|name|contact)$/i, "").trim();
  if (/^(new|lead|zillow|realtor|homes|follow|the|your|a|an)$/i.test(name.split(" ")[0] || "")) name = "";
  const emails = [...text.matchAll(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g)].map((m) => m[0].toLowerCase())
    .filter((e) => !/(zillow|realtor\.com|homes\.com|followupboss|noreply|no-reply|donotreply|notifications?@|alerts?@)/.test(e));
  const labeledEmail = grab([/(?:^|[\n·|]|\s)email\s*:\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/i]).toLowerCase();
  const email = labeledEmail || emails[0] || "";
  const labeledPhone = grab([
    /(?:^|[\n·|]|\s)(?:phone|cell|mobile|tel)\s*:\s*(\+?1?[\s.-]?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4})/i,
  ]);
  const phone = labeledPhone || grab([
    /\b(\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4})\b/,
  ]);
  const phones = [...new Set([...text.matchAll(/\b\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g)].map((m) => m[0].replace(/\D/g, "").slice(-10)))];
  let property = grab([
    /(?:^|\n)\s*(?:property|listing|address|home)\s*:\s*([^\n|]{4,90})/i,
    /interested in\s+([^\n|.]{4,90})/i,
    /\b(\d{2,6}\s+[A-Z0-9][A-Za-z0-9 .'-]*?\b(?:St|Street|Ave|Avenue|Rd|Road|Ln|Lane|Dr|Drive|Blvd|Hwy|Highway|Ct|Court|Trail|Way)\b[^\n|]{0,40})/,
  ]);
  property = property.replace(/\s+(on|via|through)\s+(zillow|realtor\.com|homes\.com|followupboss).*$/i, "").trim();
  const hasContact = !!(email || phone);
  // Confident only when name and contact clearly belong together: a labeled
  // contact block, or name and contact close together in one single-person
  // alert. Anything else is a suggestion for the agent to check, not an add.
  const labeledBlock = !!(labeledNameClean && name && labeledNameClean.toLowerCase() === name.toLowerCase() && (labeledEmail || labeledPhone) && new Set(emails).size <= 1 && phones.length <= 1);
  const nameAt = name ? text.toLowerCase().indexOf(name.toLowerCase()) : -1;
  const contactAt = [email ? text.toLowerCase().indexOf(email) : -1, phone ? text.indexOf(phone) : -1].filter((i) => i >= 0);
  const adjacent = nameAt >= 0 && contactAt.length > 0 && Math.min(...contactAt.map((i) => Math.abs(i - nameAt))) < 220;
  const singlePerson = new Set(emails).size <= 1 && phones.length <= 1;
  // An email that spells out a different full name than the lead is a mix-up
  // signal, e.g. johnpatrickhoward@ on a Kathy Lilienthal lead.
  let emailMismatch = false;
  if (name && email) {
    const parts = name.toLowerCase().replace(/[^a-z ]/g, "").split(/\s+/).filter((w) => w.length >= 3);
    const local = email.split("@")[0].replace(/[^a-z]/g, "");
    if (parts.length >= 2 && local.length >= 10 && !parts.some((w) => local.includes(w))) emailMismatch = true;
  }
  const confident = !!(name && hasContact && singlePerson && !emailMismatch && (labeledBlock || adjacent));
  const evidence = [source + " alert", name ? "name: " + name : "no name found", email ? "email: " + email : "", phone ? "phone: " + phone : "", property ? "property: " + property : ""].filter(Boolean).join(" · ");
  return { source, name, email, phone, property, confident, labeled: labeledBlock, evidence };
}
// LEAD_PARSE_END
async function detectLeadAlert(store, user, entry, fetchBody) {
  user.lead_alert_seen = user.lead_alert_seen || {};
  if (user.lead_alert_seen[entry.id]) return null;
  const quick = parseLeadAlert({ from: entry.from, subject: entry.subject, snippet: entry.snippet });
  if (!quick && !/(zillow|realtor\.com|homes\.com|followupboss)/i.test(`${entry.from} ${entry.subject}`)) return null;
  const bodyText = await fetchBody(entry.id).catch(() => "");
  const parsed = parseLeadAlert({ from: entry.from, subject: entry.subject, body: bodyText || entry.snippet });
  user.lead_alert_seen[entry.id] = new Date().toISOString();
  if (!parsed) return null;
  // Lead alert emails are the source of truth for lead info: name, email,
  // and phone usually arrive together in one labeled block at least once.
  // Keep the parsed block so the daily client check can compare cards
  // against it later, even after the email is read and gone from unread.
  user.lead_alerts = user.lead_alerts || [];
  if (!user.lead_alerts.some((a) => a.msg_id === entry.id)) {
    user.lead_alerts.push({ msg_id: entry.id, at: new Date().toISOString(), subject: entry.subject || "", ...parsed });
    user.lead_alerts = user.lead_alerts.slice(-300);
  }
  if (parsed.confident) {
    const added = addContact(user, { name: parsed.name, email: parsed.email, phone: parsed.phone, source: parsed.source === "FollowUpBoss" ? "Other" : parsed.source, note: parsed.property });
    if (added.created) {
      added.contact.stage_why = `Added automatically from a ${parsed.source} lead alert. ${parsed.evidence}`;
      added.contact.detected_from = parsed.source;
      return { kind: "created", contact: added.contact, parsed };
    }
    return { kind: "dupe", contact: added.contact, parsed };
  }
  user.lead_suggestions = user.lead_suggestions || [];
  if (!user.lead_suggestions.some((s) => s.msg_id === entry.id)) {
    user.lead_suggestions.push({ id: crypto.randomUUID(), msg_id: entry.id, status: "pending", created_at: new Date().toISOString(), from: entry.from, subject: entry.subject, ...parsed });
  }
  return { kind: "suggestion", parsed };
}

// ---------- backups ----------
// Whole-store backup is encrypted (AES-256-GCM, key from BACKUP_PASSPHRASE)
// and only leaves the server to a private destination Jordan configures:
// BACKUP_WEBHOOK_URL (nightly POST) or the token-gated export endpoint
// (BACKUP_TOKEN header). Nothing is written to the repo or Render disk.
function encryptBackup(store) {
  const pass = process.env.BACKUP_PASSPHRASE || "";
  if (!pass) return null;
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(pass, salt, 32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify({ exported_at: new Date().toISOString(), store }), "utf8"), cipher.final()]);
  return JSON.stringify({ app: "agent-assistant-backup", v: 1, salt: salt.toString("base64"), iv: iv.toString("base64"), tag: cipher.getAuthTag().toString("base64"), data: data.toString("base64") });
}
async function maybeNightlyBackup(store) {
  const url = process.env.BACKUP_WEBHOOK_URL || "";
  if (!url || !process.env.BACKUP_PASSPHRASE) return "not-configured";
  const last = store.last_backup_at ? new Date(store.last_backup_at).getTime() : 0;
  if (Date.now() - last < 20 * 3600 * 1000) return "not-due";
  const blob = encryptBackup(store);
  if (!blob) return "not-configured";
  const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: blob, signal: AbortSignal.timeout(20000) });
  if (!r.ok) throw new Error("backup webhook " + r.status);
  store.last_backup_at = new Date().toISOString();
  return "sent";
}
function myDataExport(user) {
  const copy = JSON.parse(JSON.stringify(user));
  delete copy.refresh_token; delete copy.access_token; delete copy.token_expiry;
  delete copy.ms; delete copy.ai_key; delete copy.push_subs; delete copy.scan_cache;
  return { exported_at: new Date().toISOString(), user: copy };
}


// Runs when the checker pings the app: refreshes each user's email scan,
// then pushes anything newly due or newly detected to their devices.
// Self-rate-limited and every push is recorded, so nothing sends twice.
async function runPushCheck(store) {
  const now = Date.now();
  if (store.last_push_check && now - new Date(store.last_push_check).getTime() < 10 * 60 * 1000) return "too soon";
  store.last_push_check = new Date(now).toISOString();
  try { await maybeNightlyBackup(store); } catch (e) { console.error("nightly backup failed:", e.message); }
  const FRESH_MS = 3 * 24 * 3600 * 1000;
  for (const user of Object.values(store.users || {})) {
    user.push_subs = user.push_subs || [];
    user.notified_followups = user.notified_followups || {};
    user.notified_candidates = user.notified_candidates || {};
    user.notified_leads = user.notified_leads || {};
    user.notified_emails = user.notified_emails || {};
    try { await emailEventCandidates(store, user); } catch {}
    try { runClientInfoCheck(user, now); } catch {}
    try { await syncAllInspectionDeadlines(store, user, { verify: true }); } catch {}
    // Returns how many devices actually accepted the push. An item is only
    // marked notified when this is above zero, so anything that comes due
    // before notifications are turned on still buzzes once they are.
    const send = async (payload) => {
      let delivered = 0;
      for (const sub of [...user.push_subs]) {
        const status = await webPushSend(store, sub, payload).catch(() => 0);
        if (status === 404 || status === 410) user.push_subs = user.push_subs.filter((s) => s.endpoint !== sub.endpoint);
        else if (status >= 200 && status < 300) delivered++;
      }
      return delivered;
    };
    const prefs = user.prefs || {};
    const canPush = (kind) => user.push_subs.length > 0 && prefs[kind] !== false;
    const stamp = () => new Date(now).toISOString();
    for (const c of contactsOf(user)) {
      if (!c.is_new || c.stage === "purchased" || user.notified_leads[c.id]) continue;
      const created = c.created_at ? new Date(c.created_at).getTime() : now;
      if (now - created > FRESH_MS) { user.notified_leads[c.id] = stamp(); continue; }
      if (canPush("push_leads")) {
        const delivered = await send({ title: "New lead", body: `${c.name}${c.source ? " · " + sourceInfo(c.source).label : ""}${c.note ? " · " + c.note : ""}`, url: "/app/leads" });
        if (delivered > 0) user.notified_leads[c.id] = stamp();
      }
    }
    for (const f of user.followups || []) {
      if (f.done || !f.due || user.notified_followups[f.id]) continue;
      const dueMs = new Date(f.due).getTime();
      if (dueMs <= now) {
        if (now - dueMs > FRESH_MS) { user.notified_followups[f.id] = stamp(); continue; }
        if (canPush("push_followups")) {
          const delivered = await send({ title: "Follow-up due", body: f.text + (f.note ? ` · ${f.note}` : ""), url: "/app/leads" });
          if (delivered > 0) user.notified_followups[f.id] = stamp();
        }
      }
    }
    for (const c of user.candidates || []) {
      if (user.notified_candidates[c.id]) continue;
      if (c.status === "pending") {
        const detected = c.detected_at ? new Date(c.detected_at).getTime() : now;
        if (now - detected > FRESH_MS) { user.notified_candidates[c.id] = stamp(); continue; }
        if (canPush("push_candidates")) {
          const delivered = await send({ title: "Email needs your answer", body: `${plain(c.title)} · ${c.label}`, url: "/app/emails" });
          if (delivered > 0) user.notified_candidates[c.id] = stamp();
        }
      }
    }
    if (canPush("push_emails")) {
      try {
        const unread = await mailUnread(store, user);
        let sentCount = 0;
        for (const m of unread) {
          if (sentCount >= 5) break;
          if (user.notified_emails[m.id]) continue;
          if ((hidePromoOn(user) && isPromoMail(user, m)) || AUTOMATED_FROM.test(m.from || "")) { user.notified_emails[m.id] = stamp(); continue; }
          if ((user.flow_done || []).includes(m.id)) { user.notified_emails[m.id] = stamp(); continue; }
          const arrived = m.date ? new Date(m.date).getTime() : now;
          if (isFinite(arrived) && now - arrived > FRESH_MS) { user.notified_emails[m.id] = stamp(); continue; }
          const sender = plain(m.from).split("<")[0].trim() || "someone";
          const delivered = await send({ title: `New email from ${sender}`, body: plain(m.subject || "(no subject)"), url: "/app/emails" });
          if (delivered > 0) { user.notified_emails[m.id] = stamp(); sentCount++; }
        }
      } catch {}
    }
    for (const id of [...(user.flow_done || [])]) {
      try { await mailMarkRead(store, user, id); user.flow_done = user.flow_done.filter((x) => x !== id); } catch {}
    }
    const win = oooWindow(user);
    if (win && user.refresh_token && now >= win.startMs && now <= win.endMs) {
      try { await oooPass(store, user, win, now); } catch {}
    }
  }
  saveStore(store);
  return "ok";
}

async function aiSummarize(user, msg) {
  const system = "You summarize email for a busy real estate agent. Reply with 2 to 3 short plain sentences covering what the email says and why it matters. Then, only if the email asks the agent for something or sets a deadline, add one final line starting with 'Needs:' naming what is needed and by when. No greeting, no sign-off, no formatting marks.";
  const content = `From: ${msg.from}\nSubject: ${msg.subject}\n\n${msg.body}`;
  const r = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "x-api-key": user.ai_key, "anthropic-version": "2023-06-01", "Content-Type": "application/json" },
    signal: AbortSignal.timeout(30000),
    body: JSON.stringify({ model: user.prefs && user.prefs.ai_model === "smart" ? "claude-sonnet-4-5" : AI_MODEL, max_tokens: 300, system, messages: [{ role: "user", content }] }),
  });
  if (!r.ok) throw new Error(`ai ${r.status}`);
  const data = await r.json();
  return (data.content || []).map((b) => b.text || "").join("").trim();
}

async function sendGmailReply(store, user, msg, bodyText) {  const toEmail = (msg.from.match(/<([^>]+)>/) || [])[1] || msg.from.trim();
  const subject = /^re:/i.test(msg.subject) ? msg.subject : `Re: ${msg.subject}`;
  const headers = [
    `To: ${toEmail}`,
    `Subject: ${subject}`,
    msg.messageId ? `In-Reply-To: ${msg.messageId}` : "",
    msg.messageId ? `References: ${msg.messageId}` : "",
    "Content-Type: text/plain; charset=UTF-8",
  ].filter(Boolean);
  const mime = headers.join("\r\n") + "\r\n\r\n" + bodyText;
  const raw = Buffer.from(mime, "utf8").toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return googlePost(store, user, "https://gmail.googleapis.com/gmail/v1/users/me/messages/send", { raw, threadId: msg.threadId });
}

// ---------- app data ----------
async function todayEvents(store, user) {
  const w = localDayWindow();
  const params = new URLSearchParams({
    timeMin: w.startIso,
    timeMax: w.endIso,
    singleEvents: "true",
    orderBy: "startTime",
    timeZone: DEFAULT_TZ,
    maxResults: "25",
  });
  const data = await googleGet(store, user, `https://www.googleapis.com/calendar/v3/calendars/primary/events?${params}`);
  return data.items || [];
}
async function monthEvents(store, user, y, mo) {
  const start = new Date(Date.UTC(y, mo - 1, 1) - 2 * 86400000);
  const end = new Date(Date.UTC(y, mo, 1) + 2 * 86400000);
  const params = new URLSearchParams({ timeMin: start.toISOString(), timeMax: end.toISOString(), singleEvents: "true", orderBy: "startTime", timeZone: DEFAULT_TZ, maxResults: "250" });
  const data = await googleGet(store, user, `https://www.googleapis.com/calendar/v3/calendars/primary/events?${params}`);
  const fmt = new Intl.DateTimeFormat("en-CA", { timeZone: DEFAULT_TZ, year: "numeric", month: "2-digit", day: "2-digit" });
  const byDay = {};
  for (const ev of data.items || []) {
    const key = ev.start?.date || (ev.start?.dateTime ? fmt.format(new Date(ev.start.dateTime)) : "");
    if (!key) continue;
    (byDay[key] = byDay[key] || []).push(ev);
  }
  return byDay;
}
async function inboxHighlights(store, user) {
  const list = await googleGet(store, user, "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=50&q=" + encodeURIComponent("in:inbox is:unread -in:spam -in:trash"));
  const msgs = await Promise.all((list.messages || []).map((m) =>
    googleGet(store, user, `https://gmail.googleapis.com/gmail/v1/users/me/messages/${m.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date&metadataHeaders=List-Unsubscribe&metadataHeaders=Precedence&metadataHeaders=X-Campaign&metadataHeaders=X-Mailer&metadataHeaders=List-Id`).catch(() => null)
  ));
  const out = [];
  for (const msg of msgs) {
    if (!msg) continue;
    const headers = Object.fromEntries((msg.payload?.headers || []).map((h) => [h.name, h.value]));
    out.push({ id: msg.id, from: headers.From || "", subject: headers.Subject || "(no subject)", date: headers.Date || "", unread: (msg.labelIds || []).includes("UNREAD"), snippet: msg.snippet || "", labels: msg.labelIds || [], headers: Object.fromEntries(Object.entries(headers).map(([k,v]) => [k.toLowerCase(), v])) });
  }
  return out;
}

// ---------- email event finder ----------
// Scans recent email for dated events and flags the ones missing from the
// calendar, so the user can add them with one tap. (This mirrors the "watch
// the inbox for dated events" workflow; in this web version the scan runs
// when the user opens the app. Phone text messages cannot be read by a web
// app at all; that needs a native phone app with SMS permission.)
const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
function parseCandidateDate(text, now) {
  let m = text.match(/\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+(\d{1,2})(?:st|nd|rd|th)?(?:,?\s+(\d{4}))?/i);
  let month, day, year;
  if (m) {
    month = MONTHS[m[1].toLowerCase().slice(0, 3)];
    day = Number(m[2]);
    year = m[3] ? Number(m[3]) : null;
  } else if ((m = text.match(/\b(\d{1,2})\/(\d{1,2})\/(\d{4})\b/))) {
    month = Number(m[1]) - 1;
    day = Number(m[2]);
    year = Number(m[3]);
  } else {
    const rel = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const wd = text.match(/\b(sunday|monday|tuesday|wednesday|thursday|friday|saturday)\b/i);
    if (/\btomorrow\b/i.test(text)) {
      rel.setDate(rel.getDate() + 1);
    } else if (/\btoday\b/i.test(text)) {
      // rel is already today
    } else if (wd) {
      const target = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"].indexOf(wd[1].toLowerCase());
      let add = (target - rel.getDay() + 7) % 7;
      rel.setDate(rel.getDate() + add);
    } else {
      return null;
    }
    month = rel.getMonth();
    day = rel.getDate();
    year = rel.getFullYear();
  }
  if (month < 0 || month > 11 || day < 1 || day > 31) return null;
  if (!year) {
    year = now.getFullYear();
    if (new Date(year, month, day) < new Date(now.getFullYear(), now.getMonth(), now.getDate())) year += 1;
  }
  const t = text.match(/\b(\d{1,2})(?::(\d{2}))?\s*(am|pm)\b/i);
  let hh = null, mm = 0;
  if (t) {
    hh = Number(t[1]) % 12;
    if (t[3].toLowerCase() === "pm") hh += 12;
    mm = t[2] ? Number(t[2]) : 0;
  } else {
    // Bare-hour scheduling talk ("Thursday at 2", "tomorrow at 1") rarely
    // carries am/pm. Read 1-6 as PM and 7-12 as AM/noon, the usual business
    // meaning; the time is shown on the candidate before anything is added.
    const bare = text.match(/\bat\s+(\d{1,2})(?::(\d{2}))?\b/i);
    if (bare) {
      const raw = Number(bare[1]);
      if (raw >= 1 && raw <= 12) {
        hh = raw >= 1 && raw <= 6 ? raw + 12 : raw;
        mm = bare[2] ? Number(bare[2]) : 0;
      }
    }
  }
  return { year, month, day, hh, mm };
}
async function eventsOnDay(store, user, { year, month, day }) {
  const key = `${year}-${String(month + 1).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
  const w = localDayWindow(key);
  const params = new URLSearchParams({ timeMin: w.startIso, timeMax: w.endIso, singleEvents: "true", maxResults: "50" });
  const data = await googleGet(store, user, `https://www.googleapis.com/calendar/v3/calendars/primary/events?${params}`);
  return data.items || [];
}
// ---------- candidate helpers ----------
function titleWords(text) {
  return (text || "").toLowerCase().replace(/[^a-z0-9 ]/g, " ").split(/\s+/).filter((w) => w.length > 3);
}
function summaryMatches(summary, words) {
  const s = (summary || "").toLowerCase();
  return words.length > 0 && words.filter((w) => s.includes(w)).length >= Math.min(2, words.length);
}
async function deleteCalendarEvent(store, user, eventId) {
  const token = await accessToken(store, user);
  const r = await fetch(`https://www.googleapis.com/calendar/v3/calendars/primary/events/${encodeURIComponent(eventId)}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(8000),
  });
  if (!r.ok && r.status !== 410) throw new Error(`calendar delete failed: ${r.status}`);
}
function extractTextBody(msg) {
  const parts = [];
  const walk = (p) => {
    if (!p) return;
    if (p.mimeType === "text/plain" && p.body?.data) parts.push(p.body.data);
    (p.parts || []).forEach(walk);
  };
  walk(msg.payload);
  if (!parts.length && msg.payload?.body?.data) parts.push(msg.payload.body.data);
  const raw = parts.map((d) => Buffer.from(d.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8")).join("\n");
  // ShowingTime's plain text still carries HTML fragments around names and
  // values; strip tags and decode entities so parsers see clean text.
  return raw
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&quot;/gi, '"')
    .replace(/[ \t]+/g, " ");
}
function parseTime12(text) {
  const m = String(text).match(/(\d{1,2}):(\d{2})\s*([AP]M)/i);
  if (!m) return null;
  let hh = Number(m[1]) % 12;
  if (m[3].toUpperCase() === "PM") hh += 12;
  return `${String(hh).padStart(2, "0")}:${m[2]}`;
}

// ---------- ShowingTime confirmed showings ----------
// A "YOUR SHOWING CONFIRMED" email from ShowingTime means a showing the user
// will conduct is locked in. Those are handled automatically: the detailed
// event goes straight onto the calendar, replacing any generic entry Gmail
// already created for the same showing.
const DETAIL_MARKER = "Added by Agent Assistant";
function parseShowingTime(subject, text, fromHeader) {
  if (!/^YOUR SHOWING CONFIRMED/i.test(subject || "")) return null;
  const addrM = subject.match(/\|\s*(.+?)\s+(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),/i);
  const whenM = text.match(/scheduled for \w+,\s*(\w+ \d{1,2}, \d{4})\s+(\d{1,2}:\d{2}\s*[AP]M)\s*-\s*(\d{1,2}:\d{2}\s*[AP]M)/i);
  if (!addrM || !whenM) return null;
  const dateObj = new Date(`${whenM[1]} 12:00:00`);
  if (isNaN(dateObj)) return null;
  const date = `${dateObj.getFullYear()}-${String(dateObj.getMonth() + 1).padStart(2, "0")}-${String(dateObj.getDate()).padStart(2, "0")}`;
  const grab = (re) => { const g = text.match(re); return g ? g[1].replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim() : ""; };
  const buyer = grab(/Your Buyer:\s*\**\s*([^\n|*]+)/);
  const agent = grab(/Presented by:\s*\**\s*([^\n|*]+)/);
  const brokerage = (fromHeader.match(/on behalf of (.+?)\s*</i) || [])[1] || "";
  const lockCode = grab(/Combination[\s\S]{0,40}?(\d{3,})/);
  const priceM = text.match(/\$([\d,]+)\s*\|\s*[A-Z ]+\|\s*ID#\s*(\d+)/);
  const dirLine = (text.split("\n").find((l) => /Tap on the listing address/i.test(l)) || "").replace(/[*|]/g, " ").replace(/Tap on the listing address.*$/i, "").replace(/\s+/g, " ").trim();
  const noteM = text.match(/Please make sure[^\n|]*/i);
  const desc = [
    buyer ? `Buyer: ${buyer}` : "",
    agent ? `Listing agent: ${agent}${brokerage ? `, ${brokerage}` : ""}` : "",
    lockCode ? `Lockbox: combination ${lockCode}` : "",
    /No alarm information provided/i.test(text) ? "Alarm: no alarm information provided" : "",
    dirLine ? `Directions: ${dirLine}` : "",
    noteM ? `Notes: ${noteM[0].trim()}` : "",
    priceM ? `$${priceM[1]} · MLS# ${priceM[2]}` : "",
    `${DETAIL_MARKER} from the ShowingTime confirmation email.`,
  ].filter(Boolean).join("\n");
  return {
    address: addrM[1].trim(),
    buyer,
    date,
    startTime: parseTime12(whenM[2]),
    endTime: parseTime12(whenM[3]),
    label: dateObj.toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric" }) + ` at ${whenM[2].toUpperCase()}`,
    description: desc,
  };
}
async function autoAddShowing(store, user, parsed) {
  const [y, mo, d] = parsed.date.split("-").map(Number);
  const dayEvents = await calEventsOnDay(store, user, { year: y, month: mo - 1, day: d }).catch(() => []);
  const streetKey = parsed.address.split(",")[0].toLowerCase().trim();
  const [sh, sm] = parsed.startTime.split(":").map(Number);
  const [eh, em] = parsed.endTime.split(":").map(Number);
  const startMins = sh * 60 + sm;
  const endMins = eh * 60 + em;
  const wallMins = (iso) => {
    const parts = new Date(iso).toLocaleTimeString("en-US", { hour12: false, hour: "2-digit", minute: "2-digit", timeZone: DEFAULT_TZ }).split(":").map(Number);
    return parts[0] * 60 + parts[1];
  };
  const overlaps = (ev) => {
    if (!ev.start?.dateTime) return true;
    const s = wallMins(ev.start.dateTime);
    const e = ev.end?.dateTime ? wallMins(ev.end.dateTime) : s + 60;
    return s < endMins && e > startMins;
  };
  const mentions = (ev) => `${ev.summary || ""} ${ev.location || ""}`.toLowerCase().includes(streetKey);
  const mine = dayEvents.filter((ev) => mentions(ev) && overlaps(ev));
  if (mine.some((ev) => (ev.description || "").includes(DETAIL_MARKER))) return "already";
  let replaced = false;
  for (const ev of mine) {
    await calDelete(store, user, ev.id).catch(() => {});
    replaced = true;
  }
  await calAdd(store, user, {
    title: `Showing: ${parsed.address}${parsed.buyer ? ` (${parsed.buyer})` : ""}`,
    date: parsed.date,
    time: parsed.startTime,
    endTime: parsed.endTime,
    location: parsed.address,
    description: parsed.description,
  });
  return replaced ? "replaced" : "added";
}

// Candidates are stored on the user's record the moment they are detected,
// with a status. "pending" ones are shown at the top of the Today page on
// every visit until the user answers: Add (status "added") or No (status
// "dismissed"). Answered ones never resurface. ShowingTime confirmed
// showings skip the queue entirely and land as status "auto_added".
const AUTOMATED_FROM = /(clickcontracts|northstarmls|zillow|realtor\.com|render\.com|facebook|instagram|mailchimp|constantcontact|noreply|no-reply|do-not-reply|donotreply|notifications@|alerts@|mailer-daemon)/i;

// ---------- promotional / bulk email filter ----------
// Ads, newsletters, social digests, and sign-in codes are not "emails that
// need you". Real people and important real-estate automation always stay.
function hidePromoOn(user) { return !user || !user.prefs || user.prefs.hide_promo_email !== false; }
function mailAddress(from) { const m = String(from || "").match(/<([^>]+)>/) || String(from || "").match(/[\w.+-]+@[\w.-]+/); return (m ? (m[1] || m[0]) : "").trim().toLowerCase(); }
function isPromoMail(user, m) {
  if (!m) return false;
  const from = String(m.from || ""), subject = String(m.subject || m.title || ""), snippet = String(m.snippet || "");
  const text = `${subject} ${snippet}`, addr = mailAddress(from), domain = addr.split("@")[1] || "", local = addr.split("@")[0] || "";
  const labels = m.labels || m.labelIds || [], headers = m.headers || {};
  const known = (user && user.contacts || []).some((c) => c.email && String(c.email).toLowerCase() === addr && addr);
  const invite = m.hasIcs || /^(accepted|declined|tentative|invitation|invite):/i.test(subject) || /calendar invite|meeting invitation/i.test(text);
  // A real lead alert names a person. "We've got leads" upsells do not.
  const leadAlert = /(zillow|realtor\.com|homes\.com|followupboss|sierrainteractive|northernmnre)/i.test(`${from} ${domain}`) &&
    /(new lead\s*[:\-]|lead alert\s*[:\-]|inquiry from\s+[A-Z]|message from\s+[A-Z]|[A-Z][a-z]+\s+[A-Z][a-z]+\s+(is interested|asked about|requested|wants to tour|sent you a message)|tour request from|showing request from)/.test(text) &&
    !/(we'?ve got leads|get more leads|leads in your area|buy leads|lead package|advertis|promot)/i.test(text);
  const importantAuto = /(showingtime|firstamerican|clickcontracts|docusign|dotloop|skyslope|northstarmls|followupboss)/i.test(`${from} ${domain}`) ||
    /(title company|closing|settlement|earnest|wire instructions|feedback requested|showing confirmed|document.*(completed|signed)|signature|purchase agreement|inspection (deadline|contingency))/i.test(text) && /(title|closing|showingtime|clickcontracts|first american)/i.test(`${from} ${subject}`) ||
    leadAlert || invite;
  const lenderTitle = /(title|escrow|mortgage|lending|bank|credit union|fairway|citywidehm|usbank|wellsfargo)/i.test(domain) && /(closing|loan|appraisal|underwriting|clear to close|wire|document|deadline|rate lock)/i.test(text);
  if (known || invite || importantAuto || lenderTitle) return false;
  if (labels.some((l) => ["SPAM", "TRASH", "CATEGORY_PROMOTIONS", "CATEGORY_SOCIAL", "CATEGORY_FORUMS"].includes(l))) return true;
  // Sign-in / verification codes: useful for 5 minutes, never a to-do.
  if (/\b(one-time|verification|sign-in|login|security) code\b|\bcode expires\b/i.test(text) || /(^|\.)whop\.com$/i.test(domain)) return true;
  const promoSender = /(linkedin\.com|renowned|ratemyagent|starlink|mailchimp|constantcontact|sendgrid|hubspot|marketo|pardot|vistaprint|nextdoor|weather\.com|weatherchannel|samsclub|sam'?s club|microsoft store|store@microsoft|microsoftstore|bestbuy|target\.com|walmart|amazon\.com|ebay\.com|etsy|wayfair|chewy|kohls|macys|nike|adidas|groupon|retailmenot|honey|capital one shopping)/i.test(`${from} ${domain}`) ||
    (/microsoft\.com$/i.test(domain) && !/(security|account|billing|order|shipping|password|sign-in|receipt|invoice|subscription renew)/i.test(text)) ||
    (/(zillow|realtor\.com|homes\.com)/i.test(`${from} ${domain}`) && /(we'?ve got leads|get more leads|leads in your area|buy leads|advertis|promot|market report|home value|price (drop|cut) alert|saved search|new listing|open house)/i.test(text)) ||
    (/nar\.realtor|realtor\.org|national association/i.test(`${from} ${domain}`) && !/(invoice|dues|membership.*(due|renew)|license|ce credit)/i.test(text)) ||
    (/upwork\.com/i.test(domain) && /(welcome to upwork|visa was added|financial account|jobs you may|recommended|digest|newsletter)/i.test(text));
  if (promoSender) return true;
  const bulkHeader = !!headers["list-unsubscribe"] || !!headers["list-id"] || /bulk|list|junk/i.test(headers["precedence"] || "") || !!headers["x-campaign"];
  const noReply = /(no-?reply|do-?not-?reply|notifications?@|alerts?@|newsletter@|marketing@|updates?@|digest@)/i.test(addr);
  const marketing = /(% off|sale ends|limited time|shop now|order by|webinar|newsletter|weekly digest|daily digest|you have \d+ new invit|recently posted|influencer campaign|tips and tricks|exclusive offer|free trial|upgrade now|don't miss|last chance)/i.test(text);
  const strongPromo = /(\b\d{1,3}\s*%\s*off\b|\bsave\s+\$?\d|\bbogo\b|buy one get|free shipping|promo code|coupon|gift guide|holiday gifts?|gifts? for (him|her|them|everyone)|\bsale\b|deals? of the|today only|ends (tonight|soon|today)|clearance|shop (now|the|our)|new arrivals|just dropped|price drop)/i.test(subject) ||
    /^(deals?|offers?|shop|store|news|newsletter|marketing|promotions?|hello|team|info)@/i.test(addr) && marketing;
  const personalDomain = /^(gmail|googlemail|yahoo|outlook|hotmail|live|icloud|me|aol|protonmail|proton)\./i.test(domain);
  const displayName = (from.match(/^\s*"?([^"<]+?)"?\s*</) || [])[1] || "";
  const nameTokens = displayName.toLowerCase().replace(/[^a-z ]/g, " ").split(/\s+/).filter((w) => w.length >= 3);
  const looksPerson = personalDomain || (!noReply && !bulkHeader && /^[a-z]+[._-][a-z]+$/i.test(local)) ||
    (!noReply && !marketing && nameTokens.includes(local.replace(/[^a-z]/g, "")));
  // Discount and gift-sale subjects from a brand are ads, full stop.
  // A real person on a personal domain forwarding a deal still shows.
  if (strongPromo && !personalDomain) return true;
  if (looksPerson && !marketing) return false;
  if (labels.includes("CATEGORY_UPDATES")) return true;
  if (bulkHeader && !looksPerson) return true;
  if (marketing && (noReply || bulkHeader || !looksPerson)) return true;
  return false;
}
function filterPromoMail(user, list) {
  const all = Array.isArray(list) ? list : [];
  if (!hidePromoOn(user)) return { visible: all, hidden: 0 };
  const visible = all.filter((m) => !isPromoMail(user, m));
  return { visible, hidden: all.length - visible.length };
}
function promoHiddenNote(hidden) { return hidden > 0 ? `<p class="muted">${hidden} promotional email${hidden === 1 ? "" : "s"} hidden. Real people, leads, showings, and closing mail still show. Change this in Settings.</p>` : ""; }

// ---------- email intel: what is this email, what does it want ----------
// Deterministic, no AI key needed. Every card gets a category, a plain
// summary (snippet first, subject-based fallback, never blank), the action
// it is asking for, and any proposed date/time/address/person found.
function mailIntel(m, cand) {
  const subject = plain(m.subject || m.title || "");
  const snippet = plain(m.snippet || (cand && cand.snippet) || "");
  const from = m.from || "";
  const text = `${subject} ${snippet}`;
  const low = text.toLowerCase();
  const sender = plain(from).split("<")[0].trim() || plain(from).replace(/<[^>]*>/g, "").trim() || "someone";
  let category = "Needs reply", pill = "soft", action = "Read it and reply if it needs you.";
  const schedAsk = /(would .{0,40} work|does .{0,40} work|how about|are you (free|available)|can (we|you) (meet|talk|call|tour|show)|let'?s (meet|schedule|get together)|schedule|reschedule|appointment|invite|invitation)/i.test(text);
  if (/showing|tour|walkthrough|open house/i.test(text)) { category = "Showing"; pill = "gold"; action = /confirmed/i.test(text) ? "Showing is confirmed. Check the time and address below." : "Trying to schedule a showing. Confirm or propose another time."; }
  else if (/closing|signing|settlement|title company|wire|earnest/i.test(text)) { category = "Closing"; pill = "hot"; action = "Closing related. Check the date, time, and anything you must bring or sign."; }
  else if (/inspection|appraisal|well test|septic/i.test(text)) { category = "Inspection"; pill = "gold"; action = /deadline|contingency|due/i.test(text) ? "Inspection deadline in here. Note the due date below." : "Inspection related. Check who is scheduling it and by when."; }
  else if (/(zillow|realtor\.com|homes\.com|followupboss)/i.test(`${from} ${subject}`) || /new lead|lead alert|inquiry|interested in|asked about/i.test(text)) { category = "New lead"; pill = "hot"; action = "New lead. Reach out fast, then check the Leads page."; }
  else if (/sign|signature|docusign|clickcontracts|dotloop|skyslope|document|agreement|amendment|addendum|offer|purchase agreement/i.test(text)) { category = "Document"; pill = "gold"; action = /please sign|signature (needed|requested|required)|awaiting.*sign/i.test(text) ? "A signature is being asked for. Open it and check who still needs to sign." : "Document or offer update. Check what changed and who signed."; }
  else if (/deadline|due (by|on)|expires|expiring|final acceptance/i.test(text)) { category = "Deadline"; pill = "hot"; action = "There is a deadline in here. Note the date below."; }
  else if (/invoice|payment|paid|receipt|bill|balance due/i.test(text)) { category = "Money"; pill = "soft"; action = "Money related. Check the amount and due date."; }
  else if (schedAsk) { category = "Meeting / call"; pill = "gold"; action = "Trying to schedule a meeting or call. Confirm the time or propose another."; }
  else if (AUTOMATED_FROM.test(from)) { category = "FYI"; pill = "soft"; action = "Automated update. Skim it, mark read if nothing is needed."; }
  // proposed date/time: candidate wins (already validated), else parse text
  let whenLabel = "", date = "", time = "";
  if (cand && cand.date) { date = cand.date; time = cand.time || ""; whenLabel = cand.label || date; }
  else {
    const when = parseCandidateDate(text, new Date());
    if (when) {
      date = `${when.year}-${String(when.month + 1).padStart(2, "0")}-${String(when.day).padStart(2, "0")}`;
      time = when.hh === null ? "" : `${String(when.hh).padStart(2, "0")}:${String(when.mm).padStart(2, "0")}`;
      whenLabel = new Date(when.year, when.month, when.day).toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric" }) + (when.hh === null ? "" : ` at ${when.hh % 12 || 12}:${String(when.mm).padStart(2, "0")} ${when.hh >= 12 ? "PM" : "AM"}`);
      if (schedAsk && category === "Needs reply") { category = "Meeting / call"; pill = "gold"; }
      if (schedAsk || ["Showing", "Closing", "Inspection", "Meeting / call"].includes(category)) action = `Trying to schedule: ${whenLabel}. ` + action;
    }
  }
  if (cand && cand.date) action = `Trying to schedule: ${whenLabel}. It is not on your calendar yet.`;
  const addrM = text.match(/\b\d{1,6}(?:\s+(?:NW|NE|SW|SE|N|S|E|W))?(?:\s+[A-Z0-9][A-Za-z0-9.'-]*){0,4}?\s+(?:Road|Rd|Street|St|Avenue|Ave|Lane|Ln|Drive|Dr|Court|Ct|Trail|Highway|Hwy|Boulevard|Blvd|Place|Pl|Way)\b/);
  const address = addrM ? addrM[0].trim() : "";
  const personM = text.match(/(?:[Bb]uyer|[Cc]lient|[Ll]ead|[Nn]ame)[:\s]+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})/);
  const person = personM ? personM[1] : "";
  const moneyM = text.match(/\$[\d,]+(?:\.\d{2})?/);
  let summary = snippet.replace(/\s+/g, " ").trim();
  if (summary.length > 240) summary = summary.slice(0, 237).trim() + "...";
  if (!summary) summary = `${category} email from ${sender}${subject ? `: ${subject}` : ""}. Open it in the flow to read the full message.`;
  const facts = [whenLabel ? `🗓 ${whenLabel}` : "", address ? `📍 ${address}` : "", person ? `👤 ${person}` : "", moneyM ? moneyM[0] : ""].filter(Boolean);
  return { category, pill, summary, action, facts, date, time, whenLabel, address, scheduling: !!(date && (schedAsk || cand || ["Showing", "Closing", "Inspection", "Meeting / call"].includes(category))) };
}
function mailIntelHtml(intel) {
  return `<div><span class="mailpill ${intel.pill}">${esc(intel.category)}</span></div><div class="mailwhat">${esc(intel.summary)}</div><div class="mailaction">${esc(intel.action)}</div>${intel.facts.length ? `<div class="mailfacts">${intel.facts.map(esc).join(" · ")}</div>` : ""}`;
}
const CONFIRM_SUBJECT = /^(re:\s*)?(confirmed|confirmation|receipt|invoice|payment received|booking confirmed|order confirmed)/i;
async function emailEventCandidates(store, user) {
  user.candidates = user.candidates || [];
  const known = new Set(user.candidates.map((c) => c.id));
  const now = new Date();
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const horizon = new Date(today); horizon.setDate(horizon.getDate() + 30);
  let changed = false;
  const freshById = new Map();
  let fetchBody = async () => "";
  if (providerFor(user, "mail") === "microsoft") {
    const since = new Date(now.getTime() - 7 * 24 * 3600 * 1000).toISOString();
    const sel = "$select=id,from,subject,bodyPreview,receivedDateTime,hasAttachments,inferenceClassification,internetMessageHeaders";
    const recent = await graphReq(store, user, "GET", "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages?$top=50&$orderby=" + encodeURIComponent("receivedDateTime desc") + "&" + sel + "&$filter=" + encodeURIComponent(`receivedDateTime ge ${since}`)).catch(() => ({ value: [] }));
    const stSearch = await graphReq(store, user, "GET", "https://graph.microsoft.com/v1.0/me/messages?$search=" + encodeURIComponent('"YOUR SHOWING CONFIRMED"') + "&$top=25&" + sel, null, { ConsistencyLevel: "eventual" }).catch(() => ({ value: [] }));
    const inspSearch = await graphReq(store, user, "GET", "https://graph.microsoft.com/v1.0/me/messages?$search=" + encodeURIComponent('"inspection deadline" OR "inspection contingency" OR "final acceptance"') + "&$top=25&" + sel, null, { ConsistencyLevel: "eventual" }).catch(() => ({ value: [] }));
    const leadSearch = await graphReq(store, user, "GET", "https://graph.microsoft.com/v1.0/me/messages?$search=" + encodeURIComponent('zillow OR realtor.com OR homes.com OR followupboss OR sierrainteractive') + "&$top=50&" + sel, null, { ConsistencyLevel: "eventual" }).catch(() => ({ value: [] }));
    for (const m of [...(recent.value || []), ...(stSearch.value || []), ...(inspSearch.value || []), ...(leadSearch.value || [])]) {
      if (!known.has(m.id)) freshById.set(m.id, { id: m.id, from: msFrom(m), subject: m.subject || "", snippet: m.bodyPreview || "", hasIcs: !!m.hasAttachments, labels: m.inferenceClassification === "other" ? ["CATEGORY_PROMOTIONS"] : [], headers: Object.fromEntries((m.internetMessageHeaders || []).map((h) => [String(h.name||"").toLowerCase(), h.value || ""])) });
    }
    fetchBody = async (id) => { const full = await msGetFullMessage(store, user, id).catch(() => null); return full ? full.body : ""; };
  } else {
    const list = await googleGet(store, user, "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=50&q=" + encodeURIComponent("newer_than:7d"));
    const stList = await googleGet(store, user, "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=25&q=" + encodeURIComponent('from:showingtime.com "YOUR SHOWING CONFIRMED" newer_than:7d')).catch(() => ({ messages: [] }));
    const inspList = await googleGet(store, user, "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=25&q=" + encodeURIComponent('("inspection deadline" OR "inspection contingency" OR "final acceptance") newer_than:7d')).catch(() => ({ messages: [] }));
    const leadList = await googleGet(store, user, "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=50&q=" + encodeURIComponent('(from:zillow.com OR from:realtor.com OR from:homes.com OR from:followupboss.com OR from:sierrainteractive.com OR from:northernmnre.com) newer_than:30d')).catch(() => ({ messages: [] }));
    const fresh = [...(list.messages || []), ...(stList.messages || []), ...(inspList.messages || []), ...(leadList.messages || [])].filter((m) => !known.has(m.id));
    const msgs = await Promise.all(fresh.map((m) =>
      googleGet(store, user, `https://gmail.googleapis.com/gmail/v1/users/me/messages/${m.id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=List-Unsubscribe&metadataHeaders=Precedence&metadataHeaders=List-Id`)
        .then((msg) => ({ id: m.id, msg }))
        .catch(() => null)
    ));
    for (const entry of msgs) {
      if (!entry) continue;
      const headers = Object.fromEntries((entry.msg.payload?.headers || []).map((h) => [h.name, h.value]));
      freshById.set(entry.id, { id: entry.id, from: headers.From || "", subject: headers.Subject || "", snippet: entry.msg.snippet || "", hasIcs: JSON.stringify(entry.msg.payload || {}).includes(".ics"), labels: entry.msg.labelIds || [], headers: Object.fromEntries(Object.entries(headers).map(([k,v]) => [k.toLowerCase(), v])) });
    }
    fetchBody = async (id) => { const full = await googleGet(store, user, `https://gmail.googleapis.com/gmail/v1/users/me/messages/${id}?format=full`).catch(() => null); return full ? extractTextBody(full) : ""; };
  }
  for (const entry of [...freshById.values()]) {
    if (hidePromoOn(user) && isPromoMail(user, entry)) continue;
    const m = { id: entry.id };
    const subject = entry.subject;
    const from = entry.from;
    if (/(zillow|realtor\.com|homes\.com|followupboss|sierrainteractive|northernmnre)/i.test(`${from} ${subject}`)) {
      const outcome = await detectLeadAlert(store, user, entry, fetchBody).catch(() => null);
      if (outcome) {
        user.candidates.push({ id: m.id, status: outcome.kind === "created" ? "lead_created" : outcome.kind === "suggestion" ? "lead_suggestion" : "lead_dupe", kind: "lead", detected_at: new Date().toISOString(), title: subject, from, date: "", time: "", label: outcome.parsed.evidence });
        changed = true;
        continue;
      }
      if ((user.lead_alert_seen || {})[m.id]) continue;
    }
    if (/showingtime\.com/i.test(from)) {
      if (/^YOUR SHOWING CONFIRMED/i.test(subject)) {
        const bodyText = await fetchBody(m.id);
        const parsed = bodyText ? parseShowingTime(subject, bodyText, from) : null;
        if (parsed) {
          const outcome = await autoAddShowing(store, user, parsed).catch(() => null);
          if (outcome) {
            user.candidates.push({
              id: m.id,
              status: "auto_added",
              kind: "showing",
              detected_at: new Date().toISOString(),
              title: `Showing: ${parsed.address}${parsed.buyer ? ` (${parsed.buyer})` : ""}`,
              from,
              date: parsed.date,
              time: parsed.startTime,
              label: parsed.label,
              note: outcome === "replaced" ? "Replaced the generic calendar entry with the detailed one." : outcome === "already" ? "Already on your calendar with full details." : "Added to your calendar with the full details.",
            });
            changed = true;
          }
        }
      }
      continue;
    }
    if (/inspection|final acceptance/i.test(`${subject} ${entry.snippet || ""}`)) {
      const outcome = await detectInspectionDeadline(store, user, entry, fetchBody).catch(() => null);
      if (outcome) {
        user.candidates.push({
          id: m.id,
          status: outcome.kind === "auto" ? "auto_added" : "inspection_suggestion",
          kind: "inspection_deadline",
          detected_at: new Date().toISOString(),
          title: outcome.kind === "auto" ? inspectionTitle(outcome.deal) : `Inspection deadline ${outcome.parsed.date} needs your OK`,
          from,
          date: outcome.parsed.date,
          time: "",
          label: outcome.parsed.evidence,
          note: outcome.kind === "auto" ? (outcome.state && outcome.state.status === "synced" ? "Deadline found in email, matched to your deal, and added to your calendar." : "Deadline found in email and saved on your deal. " + ((outcome.state && outcome.state.note) || "")) : "See Notifications to confirm which deal this belongs to.",
        });
        changed = true;
        continue;
      }
      if ((user.inspection_seen || {})[m.id] && /inspection/i.test(`${subject} ${entry.snippet || ""}`)) {
        // Generic inspection mail with no explicit deadline: record and move on.
        user.candidates.push({ id: m.id, status: "inspection_no_deadline", kind: "inspection_deadline", detected_at: new Date().toISOString(), title: subject, from, date: "", time: "", label: "No explicit inspection deadline found." });
        changed = true;
        continue;
      }
    }
    const text = `${subject} ${entry.snippet || ""}`;
    const hasIcs = entry.hasIcs;
    const isInvite = /^Invitation:/i.test(subject) || /calendar-notification@google\.com/i.test(from) || hasIcs;
    if (!isInvite && AUTOMATED_FROM.test(from)) continue;
    if (!isInvite && CONFIRM_SUBJECT.test(subject)) continue;
    const isSchedulingAsk = /(would .{0,40} work|does .{0,40} work|how about|are you (free|available)|can (we|you) (meet|talk|call)|let'?s (meet|schedule|get together)|tomorrow at \d|today at \d|\b(sunday|monday|tuesday|wednesday|thursday|friday|saturday) at \d)/i.test(text);
    if (!isInvite && !isSchedulingAsk) continue;
    const when = parseCandidateDate(text, now);
    if (!when || when.hh === null) continue;
    const candDate = new Date(when.year, when.month, when.day);
    if (candDate < today || candDate > horizon) continue;
    const dayEvents = await calEventsOnDay(store, user, when).catch(() => []);
    const words = titleWords(subject);
    const candMins = when.hh * 60 + when.mm;
    const already = dayEvents.some((ev) => {
      if (summaryMatches(ev.summary, words)) return true;
      if (!ev.start?.dateTime) return false;
      const wall = new Date(ev.start.dateTime).toLocaleTimeString("en-US", { hour12: false, hour: "2-digit", minute: "2-digit", timeZone: DEFAULT_TZ });
      const [eh, em] = wall.split(":").map(Number);
      return Math.abs(eh * 60 + em - candMins) <= 30;
    });
    if (already) continue;
    const mm = String(when.month + 1).padStart(2, "0");
    const dd = String(when.day).padStart(2, "0");
    user.candidates.push({
      id: m.id,
      status: "pending",
      detected_at: new Date().toISOString(),
      title: subject.replace(/^(re|fwd?):\s*/i, "").trim() || "Event from email",
      from,
      date: `${when.year}-${mm}-${dd}`,
      time: when.hh === null ? "" : `${String(when.hh).padStart(2, "0")}:${String(when.mm).padStart(2, "0")}`,
      label: new Date(when.year, when.month, when.day).toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric" }) + (when.hh === null ? "" : ` at ${when.hh % 12 || 12}:${String(when.mm).padStart(2, "0")} ${when.hh >= 12 ? "PM" : "AM"}`),
      snippet: entry.snippet || "",
    });
    changed = true;
  }
  if (changed) saveStore(store);
  return user.candidates
    .filter((c) => c.status === "pending")
    .sort((a, b) => `${a.date}T${a.time || "99:99"}`.localeCompare(`${b.date}T${b.time || "99:99"}`))
    .slice(0, 10);
}
function tzOffsetMs(tz, date) {
  const dtf = new Intl.DateTimeFormat("en-US", { timeZone: tz, hour12: false, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const parts = Object.fromEntries(dtf.formatToParts(date).map((p) => [p.type, p.value]));
  const asUTC = Date.UTC(+parts.year, +parts.month - 1, +parts.day, +parts.hour % 24, +parts.minute, +parts.second);
  return asUTC - date.getTime();
}
function wallToInstant(tz, dateStr, timeStr) {
  const guess = Date.parse(`${dateStr}T${timeStr}:00Z`);
  const off = tzOffsetMs(tz, new Date(guess));
  return new Date(guess - off).toISOString();
}

// ---------- Email snoozes ----------
// Skip is a 12 hour snooze, never permanent. Entries are { id, at }.
// Older entries stored as bare id strings count as already expired.
const SNOOZE_MS = 12 * 60 * 60 * 1000;
function activeSnoozes(user) {
  const now = Date.now();
  return (user.flow_skips || []).filter((s) => s && typeof s === "object" && s.at && now - s.at < SNOOZE_MS);
}
function snoozeIdSet(user) { return new Set(activeSnoozes(user).map((s) => s.id)); }
function addSnooze(user, mid) {
  const rest = (user.flow_skips || []).filter((s) => (s && typeof s === "object" ? s.id : s) !== mid);
  rest.push({ id: mid, at: Date.now() });
  user.flow_skips = rest;
}
function removeSnooze(user, mid) {
  if (user.flow_skips) user.flow_skips = user.flow_skips.filter((s) => (s && typeof s === "object" ? s.id : s) !== mid);
}

// ---------- Contacts / leads ----------
const STAGE_LABELS = { lead: "Lead", nurture: "Nurture", represented: "Represented", "on contract": "On contract", purchased: "Past client" };
function stageLabel(stage) { return STAGE_LABELS[stage] || "Lead"; }
function normEmail(e) { return String(e || "").trim().toLowerCase(); }
function normPhone(p) { return String(p || "").replace(/\D/g, "").replace(/^1(?=\d{10}$)/, ""); }
function contactsOf(user) { if (!Array.isArray(user.contacts)) user.contacts = []; return user.contacts; }
function findContactByKey(user, email, phone) {
  const e = normEmail(email), p = normPhone(phone);
  return contactsOf(user).find((c) => (e && normEmail(c.email) === e) || (p && p.length >= 7 && normPhone(c.phone) === p));
}
function addContact(user, fields) {
  const dupe = findContactByKey(user, fields.email, fields.phone);
  if (dupe) return { contact: dupe, created: false };
  const c = {
    id: crypto.randomUUID(),
    name: (fields.name || "").trim() || "(no name)",
    phone: (fields.phone || "").trim(),
    email: (fields.email || "").trim(),
    source: (fields.source || "").trim() ? sourceInfo(fields.source).label : "",
    note: (fields.note || "").trim(),
    stage: "lead",
    stage_locked: false,
    stage_why: "",
    is_new: true,
    contacted_at: null,
    purchased_at: null,
    auto_emails: true,
    timeline: [{ at: new Date().toISOString(), kind: "lead", text: "Lead added" + ((fields.source||"").trim() ? " from " + sourceInfo(fields.source).label : "") }],
    created_at: new Date().toISOString(),
  };
  contactsOf(user).push(c);
  return { contact: c, created: true };
}

function leadTimeline(c, kind, text) {
  if (!c) return;
  if (!Array.isArray(c.timeline)) c.timeline = [];
  c.timeline.unshift({ at: new Date().toISOString(), kind: kind || "note", text: String(text || "").slice(0, 500) });
  c.timeline = c.timeline.slice(0, 100);
}
function leadLastContactMs(c) {
  const times = [c.contacted_at, c.created_at].map((x) => x ? new Date(x).getTime() : 0).filter(Boolean);
  for (const t of c.timeline || []) if (["call","email","checkin","intro","welcome","review","reply"].includes(t.kind)) times.push(new Date(t.at).getTime());
  return times.length ? Math.max(...times) : Date.now();
}
function autoCheckinGap(user) { const v = parseInt(user.prefs && user.prefs.auto_checkin_days, 10); return isFinite(v) && v >= 3 && v <= 90 ? v : 14; }

// ---------- daily client info cross-check ----------
// Once a day the app checks for real mix-ups only, using evidence
// already in the app (lead alerts, suggestions, recent email senders).
// Most users have no FollowUpBoss to check against, so this stays
// quiet on normal stuff: nickname or business emails, couples sharing
// a phone or email, and user notes mentioning other people never flag.
// It only flags. It never changes a client's name, email, or
// phone on its own: fixes happen when the agent taps Fix it in
// Notifications. The one automatic cleanup is the description line
// (stage_why) after the agent edits a client, so stale evidence details
// from an old alert do not stay on the card.
function clientCheckOn(user) { return !user.prefs || user.prefs.client_info_check !== false; }
function contactNameKey(name) { return String(name || "").toLowerCase().replace(/[^a-z ]/g, " ").replace(/\s+/g, " ").trim(); }
function emailNameMismatch(name, email) {
  const parts = contactNameKey(name).split(" ").filter((w) => w.length >= 3);
  const local = normEmail(email).split("@")[0].replace(/[^a-z]/g, "");
  return parts.length >= 2 && local.length >= 10 && !parts.some((w) => local.includes(w));
}
function textEmails(text) {
  return [...new Set([...String(text || "").matchAll(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g)].map((m) => m[0].toLowerCase()))]
    .filter((e) => !/(zillow|realtor\.com|homes\.com|followupboss|noreply|no-reply|donotreply|notifications?@|alerts?@)/.test(e));
}
function textPhones(text) {
  const found = [...String(text || "").matchAll(/(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\d{3}\)?)[\s.-]\d{3}[\s.-]\d{4}\b/g)]
    .map((m) => ({ raw: m[0], norm: normPhone(m[0]) })).filter((p) => p.norm.length === 10);
  return [...new Map(found.map((p) => [p.norm, p])).values()];
}
function cleanContactDescription(contact, text) {
  let out = String(text || "");
  if (!out) return out;
  out = out.replace(/(\bname\s*:\s*)[^·\n]+/gi, (m, label) => label + contact.name + " ");
  for (const stale of textEmails(out).filter((e) => e !== normEmail(contact.email))) {
    const escRe = stale.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out = contact.email
      ? out.replace(new RegExp(escRe, "gi"), contact.email)
      : out.replace(new RegExp(`\\s*·?\\s*email\\s*:\\s*${escRe}\\s*·?`, "gi"), " · ").replace(new RegExp(escRe, "gi"), "");
  }
  for (const stale of textPhones(out).filter((p) => p.norm !== normPhone(contact.phone))) {
    const escRe = stale.raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out = contact.phone
      ? out.split(stale.raw).join(contact.phone)
      : out.replace(new RegExp(`\\s*·?\\s*(?:phone|cell|mobile)\\s*:\\s*${escRe}\\s*·?`, "gi"), " · ").split(stale.raw).join("");
  }
  return out.replace(/\s*·\s*·\s*/g, " · ").replace(/^\s*·\s*/, "").replace(/\s*·\s*$/, "").replace(/[ \t]{2,}/g, " ").trim();
}
function cleanStageWhy(contact) {
  if (contact && contact.stage_why) contact.stage_why = cleanContactDescription(contact, contact.stage_why);
}
function clientCheckIssues(user) {
  const contacts = contactsOf(user);
  const issues = [];
  const add = (issue) => {
    issue.key = issue.kind + ":" + crypto.createHash("sha256").update(JSON.stringify(issue.fingerprint)).digest("hex").slice(0, 16);
    delete issue.fingerprint;
    if (!issues.some((x) => x.key === issue.key)) issues.push(issue);
  };
  for (const c of contacts) {
    // Only flag when the email actually spells another person in the
    // app, like johnpatrickhoward@ on Kathy Lilienthal's card. A
    // nickname, maiden name, or business email is normal, never a flag.
    const local = c.email ? normEmail(c.email).split("@")[0].replace(/[^a-z]/g, "") : "";
    const other = local && emailNameMismatch(c.name, c.email)
      ? contacts.find((x) => x.id !== c.id && contactNameKey(x.name).replace(/ /g, "").length >= 6 && local.includes(contactNameKey(x.name).replace(/ /g, "")))
      : null;
    if (other) {
      add({
        kind: "email_name_mismatch", contact_id: c.id,
        title: `Check this client: ${c.name}`,
        detail: `The email on ${c.name}'s card, ${c.email}, spells ${other.name}, who is also in your app. That can happen when two people's info got mixed together. Nothing was changed. Open the lead and check the email, or tap Keep it if it is right.`,
        evidence: `On file: ${c.name} · ${c.email}${c.phone ? " · " + c.phone : ""} · Email spells: ${other.name}`,
        fix: null, fingerprint: [c.id, contactNameKey(c.name), normEmail(c.email)],
      });
    }
    // Only the automatic description (stage_why). User notes often
    // mention lenders, spouses, and other people. Those never flag.
    const staleEmails = [...new Set(textEmails(c.stage_why))]
      .filter((e) => e !== normEmail(c.email) && e !== normEmail(user.email));
    const stalePhones = [...new Map(textPhones(c.stage_why).map((p) => [p.norm, p])).values()]
      .filter((p) => p.norm !== normPhone(c.phone));
    const nameLabel = String(c.stage_why || "").match(/\bname\s*:\s*([^·\n]+)/i);
    const staleName = nameLabel && contactNameKey(nameLabel[1]) && contactNameKey(nameLabel[1]) !== contactNameKey(c.name) ? nameLabel[1].trim() : "";
    if (staleEmails.length || stalePhones.length || staleName) {
      const staleBits = [...staleEmails, ...stalePhones.map((p) => p.raw), staleName].filter(Boolean);
      add({
        kind: "stale_description", contact_id: c.id,
        title: `Check this client: ${c.name}`,
        detail: `The description on ${c.name}'s card still mentions ${staleBits.join(", ")}, which does not match the contact info on file now. Tap Fix it to clean the description up. Their name, email, and phone stay as they are.`,
        evidence: `Description says: ${c.stage_why || ""} · On file: ${c.name}${c.email ? " · " + c.email : ""}${c.phone ? " · " + c.phone : ""}`,
        fix: { type: "clean_description" }, fix_label: "Fix it, clean the description",
        fingerprint: [c.id, normEmail(c.email), normPhone(c.phone), staleEmails, stalePhones.map((p) => p.norm), staleName],
      });
    }
  }
  // Shared phone or email is normal for couples and families, so it
  // never flags on its own.
  const suggestUpdate = (c, email, phone, sourceLabel, evidenceText) => {
    const newEmail = email && normEmail(email) !== normEmail(c.email) ? normEmail(email) : "";
    const newPhone = phone && normPhone(phone) && normPhone(phone) !== normPhone(c.phone) ? String(phone).trim() : "";
    if (!newEmail && !newPhone) return;
    const bits = [newEmail ? `email ${newEmail}` : "", newPhone ? `phone ${newPhone}` : ""].filter(Boolean).join(" and ");
    const missing = (!c.email && newEmail) || (!c.phone && newPhone);
    const differs = (c.email && newEmail) || (c.phone && newPhone);
    add({
      kind: "newer_evidence", contact_id: c.id,
      title: `Check this client: ${c.name}`,
      detail: differs
        ? `${sourceLabel} shows a different ${bits} for ${c.name} than what is on the card. Nothing was changed. Tap Fix it to update the card to match the alert, or Keep it to leave it as is.`
        : `${sourceLabel} has ${bits} for ${c.name}, and the card is missing ${missing && !c.email && !c.phone ? "that info" : !c.email ? "an email" : "a phone number"}. Nothing was changed. Tap Fix it to add it to the card, or Keep it to leave it blank.`,
      evidence: `On card: ${c.name} · ${c.email || "no email"} · ${c.phone || "no phone"} · Alert: ${evidenceText || bits}`,
      fix: { type: "update_contact", email: newEmail, phone: newPhone, from_email: normEmail(c.email), from_phone: normPhone(c.phone) },
      fix_label: differs ? "Fix it, update the card" : "Fix it, add the missing info",
      fingerprint: [c.id, normEmail(c.email), normPhone(c.phone), newEmail, normPhone(newPhone)],
    });
  };
  // Stored lead alert blocks first: the strongest evidence in the app.
  // Only labeled blocks count, so a digest can never mix two people.
  for (const alert of user.lead_alerts || []) {
    if (!alert.name || !alert.labeled) continue;
    const c = contacts.find((x) => contactNameKey(x.name) === contactNameKey(alert.name));
    if (c) suggestUpdate(c, alert.email, alert.phone, `A ${alert.source || "lead"} alert email`, alert.evidence || "");
  }
  for (const sug of user.lead_suggestions || []) {
    if (sug.status !== "pending" || !sug.name) continue;
    const c = contacts.find((x) => contactNameKey(x.name) === contactNameKey(sug.name));
    if (c) suggestUpdate(c, sug.email, sug.phone, `A newer ${sug.source || "lead"} alert`);
  }
  for (const cand of user.candidates || []) {
    if (cand.kind !== "lead" || !cand.label) continue;
    const nm = (cand.label.match(/\bname\s*:\s*([^·]+)/i) || [])[1];
    if (!nm) continue;
    const c = contacts.find((x) => contactNameKey(x.name) === contactNameKey(nm));
    if (!c) continue;
    suggestUpdate(c, textEmails(cand.label)[0] || "", (textPhones(cand.label)[0] || {}).raw || "", "A lead alert in your email");
  }
  for (const m of (user.scan_cache && user.scan_cache.emails) || []) {
    if (/(zillow|realtor\.com|homes\.com|followupboss|sierrainteractive|northernmnre)/i.test(m.from || "")) {
      const parsed = typeof parseLeadAlert === "function" ? parseLeadAlert({ from: m.from, subject: m.subject, snippet: m.snippet }) : null;
      if (parsed && parsed.labeled && parsed.name) {
        const c = contacts.find((x) => contactNameKey(x.name) === contactNameKey(parsed.name));
        if (c) suggestUpdate(c, parsed.email, parsed.phone, `A ${parsed.source} alert email`, parsed.evidence);
      }
      continue;
    }
    const fromMatch = String(m.from || "").match(/^\s*"?([^"<]+?)"?\s*<([^>]+)>/);
    if (!fromMatch || AUTOMATED_FROM.test(m.from || "")) continue;
    const c = contacts.find((x) => contactNameKey(x.name) === contactNameKey(fromMatch[1]));
    if (c) suggestUpdate(c, fromMatch[2], "", "A recent email from them");
  }
  return issues;
}
function runClientInfoCheck(user, nowMs = Date.now(), opts = {}) {
  if (!clientCheckOn(user)) return { ran: false, pending: (user.client_checks || []).filter((x) => x.status === "pending") };
  const today = new Date(nowMs).toLocaleDateString("en-CA", { timeZone: DEFAULT_TZ });
  // Version 2 tightened the rules to real mix-ups only. Recompute once
  // even if today's check already ran, so old false flags disappear.
  // Dismissed flags stay dismissed, matched by key below.
  if (!opts.force && user.client_check_last_run === today && user.client_check_version === 2) {
    return { ran: false, pending: (user.client_checks || []).filter((x) => x.status === "pending") };
  }
  const existing = new Map((user.client_checks || []).map((x) => [x.key, x]));
  const nowIso = new Date(nowMs).toISOString();
  user.client_checks = clientCheckIssues(user).map((issue) => {
    const old = existing.get(issue.key);
    return {
      ...issue,
      id: old ? old.id : crypto.randomUUID(),
      status: old && old.status === "dismissed" ? "dismissed" : "pending",
      created_at: old ? old.created_at : nowIso,
      updated_at: nowIso,
    };
  }).slice(0, 200);
  user.client_check_last_run = today;
  user.client_check_version = 2;
  return { ran: true, pending: user.client_checks.filter((x) => x.status === "pending") };
}
function applyClientCheckFix(user, check) {
  const c = contactsOf(user).find((x) => x.id === check.contact_id);
  if (!c || !check.fix) return false;
  if (check.fix.type === "clean_description") {
    c.stage_why = cleanContactDescription(c, c.stage_why);
    return true;
  }
  if (check.fix.type === "update_contact") {
    let changed = false;
    if (check.fix.email && (!c.email || normEmail(c.email) === check.fix.from_email)) { c.email = check.fix.email; changed = true; }
    if (check.fix.phone && (!c.phone || normPhone(c.phone) === check.fix.from_phone)) { c.phone = check.fix.phone; changed = true; }
    if (changed) cleanStageWhy(c);
    return changed;
  }
  return false;
}

function sourceInfo(raw) {
  const s = String(raw || "").toLowerCase();
  const has = (...ws) => ws.some((w) => s.includes(w));
  if (has("zillow")) return { key: "zillow", label: "Zillow", opening: (n) => `I saw you were looking at homes on Zillow${n ? `, including ${n}` : ""}, and I wanted to introduce myself.` };
  if (has("realtor")) return { key: "realtor", label: "Realtor.com", opening: (n) => `I saw you were looking at homes on Realtor.com${n ? `, including ${n}` : ""}, and I wanted to introduce myself.` };
  if (has("homes")) return { key: "homes", label: "Homes.com", opening: (n) => `I saw you were looking at homes on Homes.com${n ? `, including ${n}` : ""}, and I wanted to introduce myself.` };
  if (has("facebook", "fb")) return { key: "facebook", label: "Facebook", opening: (n) => `I got your message on Facebook${n ? ` about ${n}` : ""}, and I wanted to reach out.` };
  if (has("sign")) return { key: "sign", label: "Sign call", opening: (n) => `Thanks for calling on ${n || "one of my listings"}.` };
  if (has("past client")) return { key: "pastclient", label: "Past client", opening: () => `Great to reconnect. I wanted to check in and see how you are doing.` };
  if (has("referr")) return { key: "referral", label: "Referral", opening: (n) => `You were referred to me${n ? ` about ${n}` : ""}, and I wanted to introduce myself.` };
  if (has("personal")) return { key: "personal", label: "Personal lead", opening: (n) => `I wanted to reach out personally${n ? ` about ${n}` : ""} and introduce myself.` };
  if (has("website", "web")) return { key: "website", label: "Website", opening: (n) => `I saw your request come through my website${n ? ` about ${n}` : ""}, and I wanted to reach out.` };
  return { key: "other", label: String(raw || "").trim() || "Other", opening: (n) => `I got your contact info${n ? ` and saw you were interested in ${n}` : ""}, and I wanted to reach out.` };
}
function sourceOptions(current) {
  const defs = ["Zillow", "Realtor.com", "Homes.com", "Facebook", "Personal lead", "Sign call", "Past client", "Referral", "Website", "Other"];
  const cur = current ? sourceInfo(current) : null;
  const extra = current && cur && !defs.includes(cur.label) ? `<option value="${esc(current)}" selected>${esc(current)}</option>` : "";
  return extra + defs.map((d) => `<option value="${d}"${cur && cur.label === d ? " selected" : ""}>${d}</option>`).join("");
}
const DEFAULT_INTRO_TEMPLATE = "Hi {first}, this is {agent}. {opening} I am happy to answer any questions you have right away, or set up a showing for a time and day that works for us.";
async function aiImproveIntro(user, text) {
  const system = "You help a real estate agent polish the template for their first intro email to a new lead. Rewrite it warmer, clearer, and more natural, and keep it short, three to five sentences. Keep every {placeholder} exactly as written and spelled the same, including {first}, {agent}, {opening}, {source}, and {property}. Do not add new placeholders and do not drop the ones that are there. Return only the improved template text, with no quotes and no explanation.";
  const r = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: { "x-api-key": user.ai_key, "anthropic-version": "2023-06-01", "Content-Type": "application/json" },
    signal: AbortSignal.timeout(30000),
    body: JSON.stringify({ model: user.prefs && user.prefs.ai_model === "smart" ? "claude-sonnet-4-5" : AI_MODEL, max_tokens: 500, system, messages: [{ role: "user", content: text }] }),
  });
  if (!r.ok) throw new Error("ai " + r.status);
  const data = await r.json();
  const out = (data.content || []).map((b) => b.text || "").join("").trim();
  if (!out) throw new Error("empty ai reply");
  if (text.includes("{first}") && !out.includes("{first}")) return text;
  if (text.includes("{opening}") && !out.includes("{opening}")) return text;
  return out;
}
function defaultIntro(user, c) {
  const tpl = ((user.prefs && user.prefs.intro_template) || "").trim() || DEFAULT_INTRO_TEMPLATE;
  const cleanName = (c.name || "").replace(/^test\b[\s:,-]*/i, "").replace(/\s*\(test\)\s*$/i, "").trim();
  const first = (cleanName.split(/\s+/)[0] || "there");
  const info = sourceInfo(c.source);
  return tpl.split("{first}").join(first).split("{name}").join(cleanName).split("{agent}").join(user.name || "your agent").split("{source}").join(info.key === "other" ? (c.source || "your inquiry") : info.label).split("{property}").join(c.note || "").split("{opening}").join(info.opening(c.note || ""));
}
async function sendGmailNew(store, user, to, subject, bodyText) {
  const headers = [`To: ${to}`, `Subject: ${subject}`, "Content-Type: text/plain; charset=UTF-8"];
  const mime = headers.join("\r\n") + "\r\n\r\n" + bodyText;
  const raw = Buffer.from(mime, "utf8").toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const token = await accessToken(store, user);
  const r = await fetch("https://gmail.googleapis.com/gmail/v1/users/me/messages/send", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ raw }),
    signal: AbortSignal.timeout(15000),
  });
  if (!r.ok) throw new Error(`gmail send failed: ${r.status}`);
  return r.json().catch(() => ({}));
}
// Every lead gets a documents folder in the user's Drive or OneDrive,
// inside one parent folder called "Agent Assistant Leads". Creation is
// best effort: if the provider refuses (for example an older connection
// that predates the write scope), the lead still saves, just with no folder.
async function googleCreateFolder(store, user, name, parentId) {
  const payload = { name, mimeType: "application/vnd.google-apps.folder" };
  if (parentId) payload.parents = [parentId];
  const f = await googlePost(store, user, "https://www.googleapis.com/drive/v3/files?fields=id,webViewLink", payload);
  return { id: f.id, url: f.webViewLink || "" };
}
async function googleFindFolder(store, user, name) {
  const q = `name='${name.replace(/'/g, "\\'")}' and mimeType='application/vnd.google-apps.folder' and trashed=false`;
  const data = await googleGet(store, user, "https://www.googleapis.com/drive/v3/files?q=" + encodeURIComponent(q) + "&fields=files(id,webViewLink)&pageSize=1");
  const f = (data.files || [])[0];
  return f ? { id: f.id, url: f.webViewLink || "" } : null;
}
async function msCreateFolder(store, user, name, parentId) {
  const url = parentId ? `https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(parentId)}/children` : "https://graph.microsoft.com/v1.0/me/drive/root/children";
  const f = await graphReq(store, user, "POST", url, { name, folder: {}, "@microsoft.graph.conflictBehavior": "fail" });
  return { id: f.id, url: f.webUrl || "" };
}
async function msFindFolder(store, user, name) {
  const data = await graphReq(store, user, "GET", "https://graph.microsoft.com/v1.0/me/drive/root/search(q='" + encodeURIComponent(name.replace(/'/g, "''")) + "')?$top=10&$select=id,name,webUrl,folder").catch(() => ({ value: [] }));
  const f = (data.value || []).find((x) => x.folder && x.name === name);
  return f ? { id: f.id, url: f.webUrl || "" } : null;
}
async function ensureLeadFolder(store, user, contact) {
  if (!contact || contact.folder_id) return false;
  const prov = providerFor(user, "files");
  if (!prov) return false;
  try {
    if (!user.leads_folder_id) {
      const parent = await ensureAppSubfolder(store, user, "leads");
      if (!parent) return false;
    }
    const made = prov === "microsoft" ? await msCreateFolder(store, user, contact.name, user.leads_folder_id) : await googleCreateFolder(store, user, contact.name, user.leads_folder_id);
    contact.folder_id = made.id;
    contact.folder_url = made.url;
    return true;
  } catch { return false; }
}
function acctLink(url, user) {
  if (!url || url === "#") return url;
  const email = (user && user.email) || "";
  if (!email) return url;
  if (!/google\.com/.test(url)) return url;
  if (/[?&]authuser=/.test(url)) return url;
  return url + (url.includes("?") ? "&" : "?") + "authuser=" + encodeURIComponent(email);
}
function renderMailBody(text) {
  const e = esc(String(text || ""));
  return e.replace(/https?:\/\/[^\s<]+/g, (u) => {
    const clean = u.replace(/&amp;/g, "&");
    const label = clean.length > 52 ? clean.slice(0, 52) + "…" : clean;
    return `<a href="${u}" target="_blank" rel="noopener">${esc(label)}</a>`;
  });
}
function mailViewLink(user, id) {
  if (providerFor(user, "mail") === "microsoft") return `https://outlook.office.com/mail/inbox/id/${encodeURIComponent(id)}`;
  const email = (user && user.email) || "";
  return `https://mail.google.com/mail/u/0/${email ? `?authuser=${encodeURIComponent(email)}` : ""}#inbox/${encodeURIComponent(id)}`;
}
function contactFirst(name) { const w = String(name || "").trim().split(/\s+/).filter((x) => !/^\(?test\)?$/i.test(x)); return w[0] || "there"; }
function welcomeEmail(user, contact) {
  const first = contactFirst(contact.name);
  const agent = user.name || "Your agent";
  return { subject: "Welcome Aboard! We're Excited to Start Your Home-Buying Journey Together", body: `Hi ${first},\n\nWelcome aboard, and thank you for choosing ${agent} to help with your home search. This email kicks things off.\n\nWhat happens next:\n1. We talk through your must-haves, your budget, and your timeline.\n2. If you are not pre-approved yet, we get that lined up so your offers are strong.\n3. I send you homes that fit, and we tour the ones you like.\n\nReply to this email, or call or text, anytime. I am glad to be in your corner.${(user.signature && user.signature.enabled) ? "" : `\n\n${agent}`}` };
}
function reviewEmail(user, contact) {
  const first = contactFirst(contact.name);
  const agent = user.name || "Your agent";
  const links = user.review_links || {};
  const lines = [];
  if (links.google) lines.push(`Google: ${links.google}`);
  if (links.zillow) lines.push(`Zillow: ${links.zillow}`);
  if (links.realtor) lines.push(`Realtor.com: ${links.realtor}`);
  return { subject: `Congratulations on your new home, ${first}!`, body: `Hi ${first},\n\nCongratulations again on closing. It was a pleasure helping you get there.\n\nIf you have a minute, a review really helps. It helps my business, and it helps the next family find the right agent. You can leave one here:\n${lines.length ? lines.join("\n") : "(Your review links go here once you add them in Settings.)"}\n\nThank you for trusting me with your move.${(user.signature && user.signature.enabled) ? "" : `\n\n${agent}`}` };
}
function defaultCheckin(user, c) {
  const first = contactFirst(c.name);
  const agentFirst = String(user.name || "your agent").split(" ")[0];
  const note = (c.note || "").trim();
  let middle;
  if (c.stage === "purchased") middle = "How is the house treating you? I hope you are settling in well and making it your own.";
  else if (c.stage === "on contract") middle = "How are you feeling with everything moving along? If anything comes up, or you need anything from me before closing, I am right here.";
  else if (c.stage === "represented") middle = "How is the home search treating you? If you want to get out and look at anything, or if what you are looking for has changed at all, I am happy to adjust and keep hunting.";
  else if (note) middle = `Last time we talked, you were looking at ${note}. Are you still shopping around, or have your plans changed since then?`;
  else middle = "Are you still thinking about buying, or have your plans changed since we last talked?";
  const body = `Hi ${first}, I was thinking of you and wanted to check in. How have you been?

${middle}

No pressure at all either way. I just wanted to reach out personally, and I am happy to help however I can.

Take care,${(user.signature && user.signature.enabled) ? "" : `
${agentFirst}`}`;
  return { subject: "Checking in", body };
}
function queuePendingEmail(user, contact, kind, why) {
  const flag = kind === "welcome" ? "welcome_state" : "review_state";
  if (!contact || contact[flag]) return false;
  user.pending_emails = user.pending_emails || [];
  if (user.pending_emails.some((p) => p.contact_id === contact.id && p.kind === kind)) { contact[flag] = "pending"; return false; }
  user.pending_emails.push({ id: "pe" + Date.now().toString(36) + Math.random().toString(36).slice(2, 7), kind, contact_id: contact.id, name: contact.name, email: contact.email || "", why: why || "", created_at: new Date().toISOString() });
  contact[flag] = "pending";
  return true;
}
const CONFIRM2_JS = `<script>document.addEventListener("click", function (ev) { var t = ev.target; if (!t || !t.closest) return; var form = t.closest("form[data-confirm2]"); if (!form) return; var btn = form.querySelector("button[type=submit]"); if (!btn || (t !== btn && !btn.contains(t))) return; if (form.getAttribute("data-armed") === "1") return; ev.preventDefault(); form.setAttribute("data-armed", "1"); btn.classList.add("working"); var old = btn.textContent; btn.textContent = "Tap again to confirm"; setTimeout(function () { form.removeAttribute("data-armed"); btn.classList.remove("working"); btn.textContent = old; }, 3000); });</script>`;
const MIC_JS = `<script>
(function () {
  var SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  document.addEventListener("click", function (e) {
    var btn = e.target && e.target.closest ? e.target.closest("[data-mic]") : null;
    if (!btn) return;
    if (!SR) { btn.style.display = "none"; return; }
    var ta = document.getElementById(btn.getAttribute("data-mic"));
    if (!ta) return;
    if (btn._rec) { try { btn._rec.stop(); } catch (err) {} return; }
    var rec = new SR();
    rec.lang = "en-US"; rec.continuous = true; rec.interimResults = true;
    var base = ta.value ? ta.value.replace(/\\s+$/, "") + " " : "";
    var finalText = "";
    btn._rec = rec;
    btn.textContent = "Listening, tap to stop";
    btn.style.background = "#c0392b"; btn.style.color = "#fff";
    var finish = function () { if (btn._rec === rec) btn._rec = null; btn.textContent = "🎤 Speak"; btn.style.background = ""; btn.style.color = ""; };
    rec.onresult = function (ev) {
      var interim = "";
      for (var i = ev.resultIndex; i < ev.results.length; i++) {
        if (ev.results[i].isFinal) { finalText += ev.results[i][0].transcript; } else { interim += ev.results[i][0].transcript; }
      }
      ta.value = base + finalText + interim;
    };
    rec.onerror = function (ev) {
      var msg = "The mic ran into a problem (" + (ev.error || "unknown") + ").";
      if (ev.error === "not-allowed" || ev.error === "service-not-allowed") msg = "The microphone is blocked for this site. Allow microphone access in your browser settings, then try again.";
      else if (ev.error === "network") msg = "The speech service could not be reached. Check your internet connection, then try again.";
      else if (ev.error === "no-speech") msg = "I did not hear anything. Tap Speak and try again.";
      else if (ev.error === "audio-capture") msg = "No microphone was found on this device.";
      alert(msg);
      finish();
    };
    rec.onend = function () { finish(); };
    try { rec.start(); } catch (err) { finish(); }
  });
})();
</script>`;
const FLASH_JS = `<script>(function () { function toast(msg) { var el = document.getElementById("aa-toast"); if (!el) { el = document.createElement("div"); el.id = "aa-toast"; el.setAttribute("style", "position:fixed;left:50%;bottom:84px;transform:translate(-50%,20px);background:#17202b;color:#fff;padding:10px 18px;border-radius:999px;font-weight:600;opacity:0;pointer-events:none;transition:all .25s;z-index:60"); document.body.appendChild(el); } el.textContent = msg; el.style.opacity = "1"; el.style.transform = "translate(-50%,0)"; setTimeout(function () { el.style.opacity = "0"; el.style.transform = "translate(-50%,20px)"; }, msg.length > 40 ? 6000 : 2200); } function setFlash(m) { try { sessionStorage.setItem("aa_flash", m); } catch (e) {} } document.addEventListener("submit", function (ev) { var f = ev.target; if (!f || !f.getAttribute) return; var m = f.getAttribute("data-done"); if (!m) return; setFlash(m); var btn = f.querySelector("button[type=submit]"); if (btn) btn.classList.add("working"); }); document.addEventListener("change", function (ev) { var t = ev.target; var f = t && t.form; if (f && f.getAttribute && f.getAttribute("data-done")) setFlash(f.getAttribute("data-done")); }); var m = null; try { var q = new URLSearchParams(location.search); m = q.get("aa_error") || q.get("aa_flash"); if (m) { q.delete("aa_error"); q.delete("aa_flash"); history.replaceState(null, "", location.pathname + (q.toString() ? "?" + q.toString() : "") + location.hash); } } catch (e) {} if (!m) { try { m = sessionStorage.getItem("aa_flash"); if (m) sessionStorage.removeItem("aa_flash"); } catch (e) {} } if (m) { if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", function () { toast(m); }); else toast(m); } })();</script>`;
function parseContactsImport(text) {
  const out = [];
  const t = String(text || "");
  if (/BEGIN:VCARD/i.test(t)) {
    for (const block of t.split(/BEGIN:VCARD/i).slice(1)) {
      const get = (re) => { const m = block.match(re); return m ? m[1].trim() : ""; };
      const name = get(/^FN[^:\r\n]*:(.+)$/mi);
      const email = get(/^EMAIL[^:\r\n]*:(.+)$/mi);
      const phone = get(/^TEL[^:\r\n]*:(.+)$/mi);
      const note = get(/^NOTE[^:\r\n]*:(.+)$/mi);
      if (name || email || phone) out.push({ name, email, phone, note, source: "Import" });
    }
    return out;
  }
  const lines = t.split(/\r?\n/).filter((l) => l.trim());
  if (!lines.length) return out;
  const splitCsv = (line) => { const cells = []; let cur = "", q = false; for (let i = 0; i < line.length; i++) { const ch = line[i]; if (q) { if (ch === '"') { if (line[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += ch; } else if (ch === '"') q = true; else if (ch === ",") { cells.push(cur); cur = ""; } else cur += ch; } cells.push(cur); return cells.map((c) => c.trim()); };
  const headCells = splitCsv(lines[0]).map((h) => h.toLowerCase());
  const hasHeader = headCells.some((h) => /name|email|phone|mail/.test(h));
  const idx = { name: 0, email: 1, phone: 2, source: 3, note: 4 };
  if (hasHeader) headCells.forEach((h, i) => { if (/e-?mail/.test(h)) idx.email = i; else if (/phone|mobile|cell/.test(h)) idx.phone = i; else if (/name/.test(h)) idx.name = i; else if (/source/.test(h)) idx.source = i; else if (/note|propert|interest/.test(h)) idx.note = i; });
  for (const line of lines.slice(hasHeader ? 1 : 0)) {
    const cells = splitCsv(line);
    const rec = { name: cells[idx.name] || "", email: cells[idx.email] || "", phone: cells[idx.phone] || "", source: cells[idx.source] || "Import", note: cells[idx.note] || "" };
    if (rec.name || rec.email || rec.phone) out.push(rec);
  }
  return out;
}

async function addCalendarEvent(store, user, { title, date, time, endTime, location, description }) {
  const nextDay = (() => { const d = new Date(`${date}T00:00:00Z`); d.setUTCDate(d.getUTCDate() + 1); return d.toISOString().slice(0, 10); })();
  const event = time
    ? { summary: title, start: { dateTime: `${date}T${time}:00`, timeZone: DEFAULT_TZ }, end: { dateTime: `${date}T${time}:00`, timeZone: DEFAULT_TZ } }
    : { summary: title, start: { date }, end: { date: nextDay } };
  if (time) {
    if (endTime) {
      event.end.dateTime = `${date}T${endTime}:00`;
    } else {
      const [h, min] = time.split(":").map(Number);
      const endH = String((h + 1) % 24).padStart(2, "0");
      event.end.dateTime = `${date}T${endH}:${String(min).padStart(2, "0")}:00`;
    }
  }
  if (location) event.location = location;
  if (description) event.description = description;
  const token = await accessToken(store, user);
  const r = await fetch("https://www.googleapis.com/calendar/v3/calendars/primary/events", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(event),
    signal: AbortSignal.timeout(10000),
  });
  if (!r.ok) throw new Error(`calendar add failed: ${r.status}`);
  return r.json();
}


async function googleFindChildFolder(store, user, name, parentId) {
  const q = `name='${name.replace(/'/g, "\\'")}' and mimeType='application/vnd.google-apps.folder' and '${parentId}' in parents and trashed=false`;
  const data = await googleGet(store, user, "https://www.googleapis.com/drive/v3/files?q=" + encodeURIComponent(q) + "&fields=files(id,webViewLink)&pageSize=1");
  const f = (data.files || [])[0];
  return f ? { id: f.id, url: f.webViewLink || "" } : null;
}
async function msFindChildFolder(store, user, name, parentId) {
  const data = await graphReq(store, user, "GET", `https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(parentId)}/children?$top=100&$select=id,name,webUrl,folder`).catch(() => ({ value: [] }));
  const f = (data.value || []).find((x) => x.folder && x.name === name);
  return f ? { id: f.id, url: f.webUrl || "" } : null;
}
async function googleMoveFolder(store, user, id, newParentId, newName) {
  const token = await accessToken(store, user);
  const meta = await (await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(id)}?fields=parents`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(10000) })).json();
  const old = (meta.parents || []).join(",");
  const r = await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(id)}?addParents=${encodeURIComponent(newParentId)}&removeParents=${encodeURIComponent(old)}&fields=id,webViewLink`, { method: "PATCH", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify({ name: newName }), signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error("drive move " + r.status);
  const j = await r.json();
  return { id: j.id, url: j.webViewLink || "" };
}
async function msMoveFolder(store, user, id, newParentId, newName) {
  const f = await graphReq(store, user, "PATCH", `https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(id)}`, { name: newName, parentReference: { id: newParentId } });
  return { id: f.id, url: f.webUrl || "" };
}
async function ensureAppFolder(store, user) {
  if (user.app_folder_id) return { id: user.app_folder_id, url: user.app_folder_url || "" };
  const prov = providerFor(user, "files");
  if (prov !== "google" && prov !== "microsoft") return null;
  try {
    let found = prov === "google" ? await googleFindFolder(store, user, "Agent Assistant") : await msFindFolder(store, user, "Agent Assistant");
    if (!found) found = prov === "google" ? await googleCreateFolder(store, user, "Agent Assistant") : await msCreateFolder(store, user, "Agent Assistant");
    if (found) { user.app_folder_id = found.id; user.app_folder_url = found.url; saveStore(store); return found; }
  } catch (e) { /* best-effort */ }
  return null;
}
async function ensureAppSubfolder(store, user, kind) {
  const idKey = kind + "_folder_id", urlKey = kind + "_folder_url";
  if (user[idKey]) return { id: user[idKey], url: user[urlKey] || "" };
  const prov = providerFor(user, "files");
  if (prov !== "google" && prov !== "microsoft") return null;
  const subName = kind === "leads" ? "Leads" : "Receipts";
  const legacyName = kind === "leads" ? "Agent Assistant Leads" : "Agent Assistant Receipts";
  try {
    const root = await ensureAppFolder(store, user);
    if (!root) return null;
    let sub = prov === "google" ? await googleFindChildFolder(store, user, subName, root.id) : await msFindChildFolder(store, user, subName, root.id);
    if (!sub) {
      const legacy = prov === "google" ? await googleFindFolder(store, user, legacyName) : await msFindFolder(store, user, legacyName);
      if (legacy && legacy.id !== root.id) { try { sub = prov === "google" ? await googleMoveFolder(store, user, legacy.id, root.id, subName) : await msMoveFolder(store, user, legacy.id, root.id, subName); } catch (e) { sub = null; } }
    }
    if (!sub) sub = prov === "google" ? await googleCreateFolder(store, user, subName, root.id) : await msCreateFolder(store, user, subName, root.id);
    if (sub) { user[idKey] = sub.id; user[urlKey] = sub.url; saveStore(store); return sub; }
  } catch (e) { /* best-effort */ }
  return null;
}
async function restructureFolders(store, user) {
  if (!user || user.folders_v2) return;
  const prov = providerFor(user, "files");
  if (prov !== "google" && prov !== "microsoft") return;
  const root = await ensureAppFolder(store, user);
  if (!root) return;
  for (const kind of ["leads", "receipts"]) {
    const subName = kind === "leads" ? "Leads" : "Receipts";
    const legacyName = kind === "leads" ? "Agent Assistant Leads" : "Agent Assistant Receipts";
    const idKey = kind + "_folder_id", urlKey = kind + "_folder_url";
    try {
      let sub = prov === "google" ? await googleFindChildFolder(store, user, subName, root.id) : await msFindChildFolder(store, user, subName, root.id);
      if (!sub && user[idKey] && user[idKey] !== root.id) { try { sub = prov === "google" ? await googleMoveFolder(store, user, user[idKey], root.id, subName) : await msMoveFolder(store, user, user[idKey], root.id, subName); } catch (e) { sub = null; } }
      if (!sub) {
        const legacy = prov === "google" ? await googleFindFolder(store, user, legacyName) : await msFindFolder(store, user, legacyName);
        if (legacy && legacy.id !== root.id) { try { sub = prov === "google" ? await googleMoveFolder(store, user, legacy.id, root.id, subName) : await msMoveFolder(store, user, legacy.id, root.id, subName); } catch (e) { sub = null; } }
      }
      if (!sub) sub = prov === "google" ? await googleCreateFolder(store, user, subName, root.id) : await msCreateFolder(store, user, subName, root.id);
      if (sub) { user[idKey] = sub.id; user[urlKey] = sub.url; }
    } catch (e) { /* best-effort per folder */ }
  }
  user.folders_v2 = true;
  saveStore(store);
}
async function googleFolderChildren(store, user, parentId) {
  const q = `'${parentId}' in parents and trashed=false`;
  const data = await googleGet(store, user, "https://www.googleapis.com/drive/v3/files?q=" + encodeURIComponent(q) + "&fields=files(id,name,mimeType,modifiedTime,webViewLink)&orderBy=modifiedTime desc&pageSize=60");
  return (data.files || []).map((f) => ({ id: f.id, name: f.name, mimeType: f.mimeType || "", modifiedTime: f.modifiedTime || "", webViewLink: f.webViewLink || "#" }));
}
async function msFolderChildren(store, user, parentId) {
  const data = await graphReq(store, user, "GET", `https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(parentId)}/children?$top=60&$select=id,name,webUrl,lastModifiedDateTime,file,folder`);
  return (data.value || []).map((f) => ({ id: f.id, name: f.name, mimeType: f.folder ? "application/vnd.google-apps.folder" : (f.file && f.file.mimeType) || "", modifiedTime: f.lastModifiedDateTime || "", webViewLink: f.webUrl || "#" }));
}
function folderChildren(store, user, parentId) { return providerFor(user, "files") === "microsoft" ? msFolderChildren(store, user, parentId) : googleFolderChildren(store, user, parentId); }
async function scopedFileSearch(store, user, q) {
  const prov = providerFor(user, "files");
  if (prov === "microsoft") {
    if (!user.app_folder_id) return [];
    const data = await graphReq(store, user, "GET", `https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(user.app_folder_id)}/search(q='${encodeURIComponent(q.replace(/'/g, "''"))}')?$top=30&$select=id,name,webUrl,lastModifiedDateTime,file,folder`);
    return (data.value || []).map((f) => ({ id: f.id, name: f.name, mimeType: f.folder ? "application/vnd.google-apps.folder" : (f.file && f.file.mimeType) || "", modifiedTime: f.lastModifiedDateTime || "", webViewLink: f.webUrl || "#" }));
  }
  const parents = [user.app_folder_id, user.leads_folder_id, user.receipts_folder_id].concat((user.contacts || []).map((c) => c.folder_id)).filter(Boolean);
  if (!parents.length) return [];
  const cond = parents.map((p) => `'${p}' in parents`).join(" or ");
  const query = `name contains '${q.replace(/'/g, "\\'")}' and (${cond}) and trashed=false`;
  const data = await googleGet(store, user, "https://www.googleapis.com/drive/v3/files?q=" + encodeURIComponent(query) + "&fields=files(id,name,mimeType,modifiedTime,webViewLink)&orderBy=modifiedTime desc&pageSize=40");
  return (data.files || []).map((f) => ({ id: f.id, name: f.name, mimeType: f.mimeType || "", modifiedTime: f.modifiedTime || "", webViewLink: f.webViewLink || "#" }));
}

async function ensureReceiptsFolder(store, user) {
  return ensureAppSubfolder(store, user, "receipts");
}
async function googleUploadFile(store, user, name, mimeType, buffer, parentId) {
  const token = await accessToken(store, user);
  const boundary = "aaUp" + Date.now().toString(36);
  const meta = JSON.stringify(parentId ? { name, parents: [parentId] } : { name });
  const body = Buffer.concat([Buffer.from("--" + boundary + "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" + meta + "\r\n--" + boundary + "\r\nContent-Type: " + (mimeType || "application/octet-stream") + "\r\n\r\n"), buffer, Buffer.from("\r\n--" + boundary + "--")]);
  const r = await fetch("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id,webViewLink", { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "multipart/related; boundary=" + boundary }, body, signal: AbortSignal.timeout(45000) });
  if (!r.ok) throw new Error("drive upload " + r.status);
  const j = await r.json();
  return { id: j.id, url: j.webViewLink || "" };
}
async function msUploadFile(store, user, name, buffer, parentId) {
  const token = await msAccessToken(store, user);
  const path = parentId ? "/me/drive/items/" + parentId + ":/" + encodeURIComponent(name) + ":/content" : "/me/drive/root:/" + encodeURIComponent(name) + ":/content";
  const r = await fetch(MS_GRAPH + path, { method: "PUT", headers: { Authorization: "Bearer " + token }, body: buffer, signal: AbortSignal.timeout(45000) });
  if (!r.ok) throw new Error("onedrive upload " + r.status);
  const j = await r.json().catch(() => ({}));
  return { id: j.id || "", url: j.webUrl || "" };
}
async function createReceiptFile(store, user, name, mimeType, buffer) {
  const prov = providerFor(user, "files");
  if (prov !== "google" && prov !== "microsoft") return null;
  try {
    const folder = await ensureReceiptsFolder(store, user);
    if (prov === "google") return await googleUploadFile(store, user, name, mimeType, buffer, folder && folder.id);
    return await msUploadFile(store, user, name, buffer, folder && folder.id);
  } catch (e) { return null; }
}
function parseMultipart(buf, contentType) {
  const m = /boundary=(.+)$/.exec(contentType || "");
  if (!m) return [];
  const boundary = "--" + m[1].trim();
  const parts = [];
  let start = buf.indexOf(boundary);
  while (start !== -1) {
    let p = start + boundary.length;
    if (buf[p] === 13 && buf[p + 1] === 10) p += 2;
    if (buf[p] === 45 && buf[p + 1] === 45) break;
    const headEnd = buf.indexOf("\r\n\r\n", p);
    if (headEnd === -1) break;
    const head = buf.toString("utf8", p, headEnd);
    const next = buf.indexOf(boundary, headEnd + 4);
    if (next === -1) break;
    const nameM = /name="([^"]+)"/.exec(head);
    const fileM = /filename="([^"]*)"/.exec(head);
    const typeM = /Content-Type:\s*([^\r\n]+)/i.exec(head);
    parts.push({ name: nameM ? nameM[1] : "", filename: fileM ? fileM[1] : "", contentType: typeM ? typeM[1].trim() : "", data: buf.slice(headEnd + 4, next - 2) });
    start = next;
  }
  return parts;
}

// ---------- routes ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, BASE_URL);
  const store = loadStore();
  try {
    if (url.pathname === "/") {
      const session = readSession(req);
      if (session && store.users[session.email]) {
        const renewal = sessionRenewalCookie(session);
        return redirect(res, "/app", renewal ? { "Set-Cookie": renewal } : {});
      }
      const configured = Boolean(CLIENT_ID && CLIENT_SECRET);
      const msConfigured = Boolean(MS_CLIENT_ID && MS_CLIENT_SECRET);
      return sendHtml(res, 200, page("Agent Assistant", `
        <div class="auth">
        <img class="logo-hero" src="/logo.webp" alt="Agent Assistant logo">
        <p class="brand">Agent <span class="accent">Assistant</span></p>
        <p class="tagline">The real estate agent's perfect assistant.</p>
        ${configured || msConfigured
          ? `${configured ? `<a class="gbtn" href="/auth/google"><svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#FFC107" d="M43.6 20.1H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.9 1.2 8 3l5.7-5.7C34.3 6.1 29.3 4 24 4 13 4 4 13 4 24s9 20 20 20 20-9 20-20c0-1.3-.1-2.6-.4-3.9z"/><path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.9 1.2 8 3l5.7-5.7C34.3 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.1H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C36.9 39.2 44 34 44 24c0-1.3-.1-2.6-.4-3.9z"/></svg>Continue with Google</a>` : ""}${msConfigured ? `<a class="gbtn" href="/auth/microsoft"><svg viewBox="0 0 23 23" aria-hidden="true"><rect x="1" y="1" width="10" height="10" fill="#f35325"/><rect x="12" y="1" width="10" height="10" fill="#81bc06"/><rect x="1" y="12" width="10" height="10" fill="#05a6f0"/><rect x="12" y="12" width="10" height="10" fill="#ffba08"/></svg>Continue with Microsoft</a>` : ""}<p class="muted">New here or already signed up, the same buttons do both. There is no separate log in.</p>`
          : `<div class="card"><strong>Almost ready.</strong><p class="muted">Google sign-in is not switched on yet. The app owner still needs to add the Google or Microsoft client ID and secret (see the setup steps in README.md).</p></div>`}
        </div>
        <h2 class="offers">What Agent Assistant does for you</h2>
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
      const info = await (await fetch("https://openidconnect.googleapis.com/v1/userinfo", { signal: AbortSignal.timeout(10000), headers: { Authorization: `Bearer ${tokens.access_token}` } })).json();
      const email = info.email;
      if (!email) return sendHtml(res, 400, page("Sign-in failed", "<p>Google did not return an email address.</p>"));
      const connectEmail = readConnectCookie(req);
      if (connectEmail && connectEmail !== email && store.users[connectEmail]) {
        const target = store.users[connectEmail];
        target.google_email = email;
        target.access_token = tokens.access_token;
        if (tokens.refresh_token) target.refresh_token = tokens.refresh_token;
        target.expires_at = Date.now() + (tokens.expires_in - 60) * 1000;
        saveStore(store);
        try { await restructureFolders(store, target); } catch (e) { /* best-effort */ }
        return redirect(res, "/app/connections", { "Set-Cookie": clearConnectCookie });
      }
      const existing = store.users[email] || {};
      store.users[email] = {
        ...existing,
        email,
        name: info.name || existing.name || "",
        picture: info.picture || existing.picture || "",
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token || existing.refresh_token || "",
        expires_at: Date.now() + (tokens.expires_in - 60) * 1000,
        google_email: email,
        ms: existing.ms || null,
        providers: existing.providers || { mail: "google", calendar: "google", files: "google" },
        followups: existing.followups || [],
        contacts: existing.contacts || [],
        candidates: existing.candidates || [],
        suggestions: existing.suggestions || {},
        flow_skips: existing.flow_skips || [],
        flow_done: existing.flow_done || [],
        push_subs: existing.push_subs || [],
        notified_followups: existing.notified_followups || {},
        notified_candidates: existing.notified_candidates || {},
        prefs: existing.prefs || {},
        summaries: existing.summaries || {},
        ooo: existing.ooo || null,
        ooo_replied: existing.ooo_replied || {},
        ai_key: existing.ai_key || "",
        ai_key_hint: existing.ai_key_hint || "",
        linked_at: existing.linked_at || new Date().toISOString(),
      };
      saveStore(store);
      try { await restructureFolders(store, store.users[email]); } catch (e) { /* best-effort */ }
      return redirect(res, "/app", { "Set-Cookie": makeSessionCookie(email) });
    }

    if (url.pathname === "/connect/google") {
      const session = readSession(req);
      if (!session || !store.users[session.email]) return redirect(res, "/auth/google");
      if (!CLIENT_ID) return sendHtml(res, 500, page("Not configured", "<p>GOOGLE_CLIENT_ID is not set on the server.</p>"));
      return redirect(res, authUrl(), { "Set-Cookie": makeConnectCookie(session.email) });
    }

    if (url.pathname === "/auth/microsoft") {
      if (!MS_CLIENT_ID) return sendHtml(res, 500, page("Not configured", "<p>Microsoft sign-in is not set on the server.</p>"));
      const session = readSession(req);
      const mode = session && store.users[session.email] ? "connect" : "login";
      return redirect(res, msAuthUrl(mode));
    }

    if (url.pathname === "/auth/microsoft/callback") {
      const code = url.searchParams.get("code");
      const mode = msStateMode(url.searchParams.get("state"));
      if (!code || !mode) return sendHtml(res, 400, page("Sign-in failed", "<p>Microsoft did not return a valid sign-in code.</p>"));
      const tokens = await msExchangeCode(code);
      const me = await (await fetch("https://graph.microsoft.com/v1.0/me?$select=displayName,mail,userPrincipalName", { signal: AbortSignal.timeout(10000), headers: { Authorization: `Bearer ${tokens.access_token}` } })).json();
      const email = me.mail || me.userPrincipalName;
      if (!email) return sendHtml(res, 400, page("Sign-in failed", "<p>Microsoft did not return an email address.</p>"));
      const msData = {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token || "",
        expires_at: Date.now() + (tokens.expires_in - 60) * 1000,
        email,
        name: me.displayName || "",
      };
      if (mode === "connect") {
        const session = readSession(req);
        if (session && store.users[session.email]) {
          const target = store.users[session.email];
          target.ms = msData;
          saveStore(store);
          try { await restructureFolders(store, target); } catch (e) { /* best-effort */ }
          return redirect(res, "/app/connections");
        }
      }
      const existing = store.users[email];
      if (existing) {
        existing.ms = msData;
        if (!existing.name && msData.name) existing.name = msData.name;
        saveStore(store);
        try { await restructureFolders(store, existing); } catch (e) { /* best-effort */ }
        return redirect(res, "/app", { "Set-Cookie": makeSessionCookie(email) });
      }
      store.users[email] = {
        email,
        name: msData.name,
        picture: "",
        access_token: "",
        refresh_token: "",
        expires_at: 0,
        google_email: "",
        ms: msData,
        providers: { mail: "microsoft", calendar: "microsoft", files: "microsoft" },
        followups: [],
        contacts: [],
        candidates: [],
        suggestions: {},
        flow_skips: [],
        flow_done: [],
        push_subs: [],
        notified_followups: {},
        notified_candidates: {},
        prefs: {},
        summaries: {},
        ooo: null,
        ooo_replied: {},
        ai_key: "",
        ai_key_hint: "",
        linked_at: new Date().toISOString(),
      };
      saveStore(store);
      return redirect(res, "/app", { "Set-Cookie": makeSessionCookie(email) });
    }

    if (url.pathname === "/auth/disconnect-ms") {
      const session = readSession(req);
      if (session && store.users[session.email]) {
        store.users[session.email].ms = null;
        saveStore(store);
      }
      return redirect(res, "/app/connections");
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

    if (url.pathname === "/sw.js") {
      res.writeHead(200, { "Content-Type": "application/javascript", "Cache-Control": "no-cache" });
      return res.end(SW_CODE);
    }
    const assetName = url.pathname.slice(1);
    if (ASSETS[assetName]) {
      res.writeHead(200, { "Content-Type": ASSET_TYPES[assetName], "Cache-Control": "public, max-age=86400" });
      return res.end(ASSETS[assetName]);
    }
    if (url.pathname === "/manifest.webmanifest") {
      res.writeHead(200, { "Content-Type": "application/manifest+json", "Cache-Control": "no-cache" });
      return res.end(JSON.stringify({ name: "Agent Assistant", short_name: "Agent Assistant", start_url: "/app", scope: "/", display: "standalone", background_color: "#f4efe6", theme_color: "#f4efe6", icons: [{ src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" }, { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" }] }));
    }
    if (url.pathname === "/api/push/vapid") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ publicKey: ensureVapid(store).pub }));
    }
    if (url.pathname === "/api/push/check") {
      const result = await runPushCheck(store).catch((e) => String(e.message || e));
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ result }));
    }

    if (url.pathname === "/api/backup/export") {
      const token = process.env.BACKUP_TOKEN || "";
      if (!token || req.headers["x-backup-token"] !== token) { res.writeHead(404, { "Content-Type": "application/json" }); return res.end(JSON.stringify({ error: "not found" })); }
      const blob = encryptBackup(store);
      if (!blob) { res.writeHead(503, { "Content-Type": "application/json" }); return res.end(JSON.stringify({ error: "BACKUP_PASSPHRASE is not set" })); }
      store.last_backup_at = new Date().toISOString(); saveStore(store);
      res.writeHead(200, { "Content-Type": "application/json", "Content-Disposition": "attachment; filename=agent-assistant-backup.json" });
      return res.end(blob);
    }

    // everything below needs a signed-in user
    const session = readSession(req);
    const user = session ? store.users[session.email] : null;
    if (!user) return redirect(res, "/");

    if (url.pathname === "/api/push/subscribe" && req.method === "POST") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      try {
        const sub = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (sub && sub.endpoint && sub.keys && sub.keys.p256dh && sub.keys.auth) {
          user.push_subs = user.push_subs || [];
          if (!user.push_subs.some((s) => s.endpoint === sub.endpoint)) {
            user.push_subs.push({ endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } });
            saveStore(store);
          }
        }
      } catch {}
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ ok: true }));
    }
    if (url.pathname === "/api/push/test" && req.method === "POST") {
      let sent = 0;
      for (const sub of [...(user.push_subs || [])]) {
        const status = await webPushSend(store, sub, { title: "Agent Assistant", body: "Notifications are on. This is your test buzz.", url: "/app" }).catch(() => 0);
        if (status === 404 || status === 410) user.push_subs = user.push_subs.filter((s) => s.endpoint !== sub.endpoint);
        else if (status >= 200 && status < 300) sent++;
      }
      saveStore(store);
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ ok: true, sent }));
    }
    if (url.pathname === "/api/settings/review-link" && req.method === "POST") {
      const body = await readBody(req);
      const which = body.get("which");
      user.review_links = user.review_links || {};
      if (["google", "zillow", "realtor"].includes(which)) user.review_links[which] = (body.get("link") || "").trim();
      saveStore(store);
      return redirect(res, "/app/settings");
    }
    if (url.pathname === "/api/settings/signature" && req.method === "POST") {
      const body = await readBody(req);
      user.signature = { enabled: !!body.get("sig_enabled"), name: (body.get("sig_name") || "").trim(), phone: (body.get("sig_phone") || "").trim(), brokerage: (body.get("sig_brokerage") || "").trim() };
      saveStore(store);
      return redirect(res, "/app/settings");
    }
    if (url.pathname === "/api/settings/intro-ai" && req.method === "POST") {
      const body = await readBody(req);
      const text = (body.get("text") || "").trim();
      res.writeHead(200, { "Content-Type": "application/json" });
      if (!user.ai_key) return res.end(JSON.stringify({ ok: false, error: "Add your Claude key in Connections first, then AI can help with the wording." }));
      if (!text) return res.end(JSON.stringify({ ok: false, error: "The draft box is empty." }));
      try { return res.end(JSON.stringify({ ok: true, text: await aiImproveIntro(user, text) })); }
      catch (e) { return res.end(JSON.stringify({ ok: false, error: "AI could not improve it just now. Try again in a bit." })); }
    }
    if (url.pathname === "/api/settings/prefs" && req.method === "POST") {
      const body = await readBody(req);
      user.prefs = user.prefs || {};
      user.prefs.push_followups = !!body.get("push_followups");
      user.prefs.push_candidates = !!body.get("push_candidates");
      user.prefs.push_leads = !!body.get("push_leads");
      user.prefs.push_emails = !!body.get("push_emails");
      user.prefs.overlap_warnings_optin = !!body.get("overlap_warnings_optin"); delete user.prefs.overlap_warnings;
      user.prefs.inspection_calendar = !!body.get("inspection_calendar");
      user.prefs.client_info_check = !!body.get("client_info_check");
      user.prefs.hide_promo_email = !!body.get("hide_promo_email"); user.scan_cache = null;
      const splitV = parseFloat(body.get("split_pct")); if (isFinite(splitV) && splitV >= 0 && splitV <= 100) user.prefs.split_pct = splitV;
      const rateV = parseFloat(body.get("commission_rate")); if (isFinite(rateV) && rateV >= 0 && rateV <= 100) user.prefs.commission_rate = rateV;
      user.prefs.ai_model = body.get("ai_model") === "smart" ? "smart" : "fast";
      user.prefs.intro_template = (body.get("intro_template") || "").trim();
      if (user.prefs.inspection_calendar) await syncAllInspectionDeadlines(store, user, { verify: true }).catch(() => {});
      if (user.prefs.client_info_check) { try { runClientInfoCheck(user, Date.now(), { force: true }); } catch {} }
      saveStore(store);
      return redirect(res, "/app/settings");
    }
    if (url.pathname === "/api/settings/providers" && req.method === "POST") {
      const body = await readBody(req);
      user.providers = user.providers || {};
      for (const svc of ["mail", "calendar", "files"]) {
        const v = body.get("prov_" + svc);
        if (v === "google" && googleConnected(user)) user.providers[svc] = "google";
        if (v === "microsoft" && msConnected(user)) user.providers[svc] = "microsoft";
      }
      user.scan_cache = null;
      saveStore(store);
      return redirect(res, "/app/connections");
    }
    if (url.pathname === "/api/ooo" && req.method === "POST") {
      const body = await readBody(req);
      user.ooo = {
        enabled: !!body.get("enabled"),
        start_date: (body.get("start_date") || "").trim(),
        start_time: (body.get("start_time") || "").trim(),
        end_date: (body.get("end_date") || "").trim(),
        end_time: (body.get("end_time") || "").trim(),
        message: (body.get("message") || "").trim(),
      };
      saveStore(store);
      return redirect(res, "/app/ooo");
    }
    if (url.pathname === "/api/backup/my-data") {
      const blob = JSON.stringify(myDataExport(user), null, 2);
      res.writeHead(200, { "Content-Type": "application/json", "Content-Disposition": "attachment; filename=agent-assistant-my-data.json" });
      return res.end(blob);
    }
    if (url.pathname === "/api/deals/add" && req.method === "POST") {
      const body = await readBody(req);
      const deal = readDealForm(user, body, null);
      dealsOf(user).unshift(deal);
      const state = await syncInspectionDeadline(store, user, deal).catch(() => null);
      saveStore(store);
      return redirect(res, "/app/deals" + (deal.inspection_date ? `?inspection=${state && state.status ? state.status : "saved"}` : ""));
    }
    if (url.pathname === "/api/deals/update" && req.method === "POST") {
      const body = await readBody(req);
      const idx = dealsOf(user).findIndex((d) => d.id === body.get("id"));
      let state = null;
      if (idx >= 0) {
        user.deals[idx] = readDealForm(user, body, user.deals[idx]);
        state = await syncInspectionDeadline(store, user, user.deals[idx]).catch(() => null);
        saveStore(store);
      }
      const deal = idx >= 0 ? user.deals[idx] : null;
      return redirect(res, "/app/deals" + (deal && deal.inspection_date ? `?inspection=${state && state.status ? state.status : "saved"}` : ""));
    }
    if (url.pathname === "/api/deals/delete" && req.method === "POST") {
      const body = await readBody(req);
      const doomed = dealsOf(user).find((d) => d.id === body.get("id"));
      if (doomed && doomed.inspection_cal && doomed.inspection_cal.event_id) {
        await calDeleteFrom(store, user, doomed.inspection_cal.provider, doomed.inspection_cal.event_id).catch(() => {});
      }
      user.deals = dealsOf(user).filter((d) => d.id !== body.get("id"));
      saveStore(store);
      return redirect(res, "/app/deals");
    }
    if (url.pathname === "/api/inspection-suggestion/add" && req.method === "POST") {
      const body = await readBody(req);
      const sug = (user.inspection_suggestions || []).find((x) => x.id === body.get("id"));
      const deal = dealsOf(user).find((d) => d.id === body.get("deal_id"));
      if (sug && sug.status === "pending" && deal) {
        deal.inspection_date = sug.date;
        deal.inspection_source = `Email from ${sug.from || "unknown sender"}, confirmed by you: ${sug.evidence}`;
        await syncInspectionDeadline(store, user, deal).catch(() => {});
        sug.status = "added";
        saveStore(store);
      }
      return redirect(res, "/app/notifications");
    }
    if (url.pathname === "/api/inspection-suggestion/dismiss" && req.method === "POST") {
      const body = await readBody(req);
      const sug = (user.inspection_suggestions || []).find((x) => x.id === body.get("id"));
      if (sug) { sug.status = "dismissed"; saveStore(store); }
      return redirect(res, "/app/notifications");
    }
    if (url.pathname === "/api/deals/checklist" && req.method === "POST") {
      const body = await readBody(req);
      const d = dealsOf(user).find((x) => x.id === body.get("id"));
      const key = body.get("key") || "";
      if (d && DEAL_MILESTONES.some(([k]) => k === key)) {
        d.checklist_done = d.checklist_done || {};
        d.checklist_done[key] = !d.checklist_done[key];
        saveStore(store);
      }
      return redirect(res, body.get("back") === "home" ? "/app" : "/app/deals");
    }
    if (url.pathname === "/api/showing/access" && req.method === "POST") {
      const body = await readBody(req);
      const key = (body.get("key") || "").slice(0, 300);
      const access = (body.get("access") || "").trim().slice(0, 200);
      if (key) { user.showing_access = user.showing_access || {}; if (access) user.showing_access[key] = access; else delete user.showing_access[key]; saveStore(store); }
      return redirect(res, "/app");
    }
    if (url.pathname === "/api/notifications/clear" && req.method === "POST") {
      const body = await readBody(req);
      const fps = body.getAll("fp").map((x) => String(x || "").slice(0, 300)).filter(Boolean).slice(0, 300);
      const cur = Array.isArray(user.cleared_notifications) ? user.cleared_notifications : [];
      user.cleared_notifications = [...new Set([...cur, ...fps])].slice(-500);
      saveStore(store);
      const back = ["/app", "/app/notifications", "/app/brief", "/app/emails", "/app/calendar", "/app/leads", "/app/deals"].includes(body.get("back")) ? body.get("back") : "/app";
      return flashRedirect(res, back, "Notifications cleared. Leads, clients, and deals are untouched and still in the app.");
    }
    if (url.pathname === "/api/client-check/fix" && req.method === "POST") {
      const body = await readBody(req);
      const check = (user.client_checks || []).find((x) => x.id === body.get("id"));
      let fixed = false;
      if (check && check.status === "pending") {
        fixed = applyClientCheckFix(user, check);
        if (fixed) check.status = "fixed";
        try { runClientInfoCheck(user, Date.now(), { force: true }); } catch {}
        saveStore(store);
      }
      return flashRedirect(res, "/app/notifications", fixed ? "Fixed. The card is updated." : "That one could not be fixed automatically. Open the lead and check it by hand.", !fixed);
    }
    if (url.pathname === "/api/client-check/keep" && req.method === "POST") {
      const body = await readBody(req);
      const check = (user.client_checks || []).find((x) => x.id === body.get("id"));
      if (check) { check.status = "dismissed"; saveStore(store); }
      return flashRedirect(res, "/app/notifications", "Kept as is. It will not be flagged again unless the info changes.");
    }
    if (url.pathname === "/api/lead-suggestion/add" && req.method === "POST") {
      const body = await readBody(req);
      const sug = (user.lead_suggestions || []).find((x) => x.id === body.get("id"));
      if (sug && sug.status === "pending") {
        const name = (body.get("name") || sug.name || "").trim();
        const added = addContact(user, { name, email: sug.email, phone: sug.phone, source: sug.source === "FollowUpBoss" ? "Other" : sug.source, note: sug.property });
        if (added.created) added.contact.stage_why = `You confirmed this lead from a ${sug.source} alert. ${sug.evidence}`;
        sug.status = "added";
        saveStore(store);
        if (added.created) { await ensureLeadFolder(store, user, added.contact); saveStore(store); }
      }
      return redirect(res, "/app/notifications");
    }
    if (url.pathname === "/api/lead-suggestion/dismiss" && req.method === "POST") {
      const body = await readBody(req);
      const sug = (user.lead_suggestions || []).find((x) => x.id === body.get("id"));
      if (sug) { sug.status = "dismissed"; saveStore(store); }
      return redirect(res, "/app/notifications");
    }
    if (url.pathname === "/api/contacts/add" && req.method === "POST") {
      const body = await readBody(req);
      const added = addContact(user, { name: body.get("name"), phone: body.get("phone"), email: body.get("email"), source: body.get("source"), note: body.get("note") });
      saveStore(store);
      if (added.created) { await ensureLeadFolder(store, user, added.contact); saveStore(store); }
      return redirect(res, "/app/leads");
    }
    if (url.pathname === "/api/receipts/add" && req.method === "POST") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const parts = parseMultipart(Buffer.concat(chunks), req.headers["content-type"]);
      const field = (n) => { const p = parts.find((x) => x.name === n && !x.filename); return p ? p.data.toString("utf8").trim() : ""; };
      const filePart = parts.find((x) => x.name === "photo" && x.filename);
      const amount = parseFloat(field("amount")) || 0;
      const date = /^\d{4}-\d{2}-\d{2}$/.test(field("date")) ? field("date") : new Date().toLocaleDateString("en-CA", { timeZone: "America/Chicago" });
      const note = field("note").slice(0, 200);
      let savedFile = null;
      let fname = "";
      if (filePart && filePart.data.length && filePart.data.length < 15 * 1024 * 1024) {
        const ext = (filePart.filename.split(".").pop() || "jpg").replace(/[^a-zA-Z0-9]/g, "").slice(0, 5) || "jpg";
        fname = "Receipt " + date + (amount ? " $" + amount.toFixed(2) : "") + "." + ext;
        savedFile = await createReceiptFile(store, user, fname, filePart.contentType, filePart.data);
      }
      user.receipts = user.receipts || [];
      user.receipts.unshift({ id: "r" + Date.now().toString(36), date, amount, note, file_id: savedFile ? savedFile.id : "", file_url: savedFile ? savedFile.url : "", name: fname, created_at: new Date().toISOString() });
      saveStore(store);
      return redirect(res, "/app/receipts");
    }
    if (url.pathname === "/api/receipts/delete" && req.method === "POST") {
      const body = await readBody(req);
      const rid = body.get("rid") || "";
      user.receipts = (user.receipts || []).filter((r) => r.id !== rid);
      saveStore(store);
      return redirect(res, "/app/receipts");
    }
    if (url.pathname === "/api/contacts/folder" && req.method === "POST") {
      const body = await readBody(req);
      const c = contactsOf(user).find((x) => x.id === body.get("id"));
      if (c) { await ensureLeadFolder(store, user, c); saveStore(store); }
      if (body.get("ajax") === "1") { res.writeHead(200, { "Content-Type": "application/json" }); return res.end(JSON.stringify(c && c.folder_url ? { ok: true, url: acctLink(c.folder_url, user) } : { ok: false })); }
      return redirect(res, "/app/leads" + (c && c.stage === "purchased" ? "?view=past" : ""));
    }
    if (url.pathname === "/api/files/folder-create" && req.method === "POST") {
      const body = await readBody(req);
      const name = String(body.get("name") || "").trim().slice(0, 80);
      const parentId = String(body.get("parent") || "");
      const prov = providerFor(user, "files");
      if (name && (prov === "google" || prov === "microsoft")) {
        try {
          await restructureFolders(store, user);
          const allowed = new Set([user.app_folder_id, user.leads_folder_id, user.receipts_folder_id].filter(Boolean));
          for (const c of user.contacts || []) if (c.folder_id) allowed.add(c.folder_id);
          for (const pid of [...allowed]) { try { const kids = await folderChildren(store, user, pid); for (const k of kids) if (k.mimeType === "application/vnd.google-apps.folder") allowed.add(k.id); } catch (e) {} }
          if (allowed.has(parentId)) { if (prov === "google") await googleCreateFolder(store, user, name, parentId); else await msCreateFolder(store, user, name, parentId); }
        } catch (e) { /* best-effort */ }
      }
      return redirect(res, "/app/files");
    }
    if (url.pathname === "/api/files/folder-delete" && req.method === "POST") {
      const body = await readBody(req);
      const id = String(body.get("id") || "");
      const prov = providerFor(user, "files");
      const system = new Set([user.app_folder_id, user.leads_folder_id, user.receipts_folder_id].filter(Boolean));
      for (const c of user.contacts || []) if (c.folder_id) system.add(c.folder_id);
      if (id && !system.has(id) && (prov === "google" || prov === "microsoft")) {
        try {
          const parents = [user.app_folder_id, user.leads_folder_id, user.receipts_folder_id].filter(Boolean);
          for (const c of user.contacts || []) if (c.folder_id) parents.push(c.folder_id);
          let inside = false;
          for (const pid of parents) { const kids = await folderChildren(store, user, pid); if (kids.some((k) => k.id === id && k.mimeType === "application/vnd.google-apps.folder")) { inside = true; break; } }
          if (inside) {
            if (prov === "google") { const token = await accessToken(store, user); await fetch(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(id)}`, { method: "PATCH", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify({ trashed: true }), signal: AbortSignal.timeout(10000) }); }
            else await graphReq(store, user, "DELETE", `https://graph.microsoft.com/v1.0/me/drive/items/${encodeURIComponent(id)}`);
          }
        } catch (e) { /* best-effort */ }
      }
      return redirect(res, "/app/files");
    }
    if (url.pathname === "/api/contacts/upload" && req.method === "POST") {
      const chunks = [];
      for await (const ch of req) chunks.push(ch);
      const parts = parseMultipart(Buffer.concat(chunks), req.headers["content-type"]);
      const field = (n) => { const p = parts.find((x) => x.name === n && !x.filename); return p ? p.data.toString("utf8").trim() : ""; };
      const filePart = parts.find((x) => x.name === "file" && x.filename);
      const c = contactsOf(user).find((x) => x.id === field("id"));
      let ok = false;
      if (c && filePart && filePart.data.length && filePart.data.length < 15 * 1024 * 1024) {
        if (await ensureLeadFolder(store, user, c)) {
          saveStore(store);
          try {
            const prov = providerFor(user, "files");
            const fname = String(filePart.filename).split(/[\\/]/).pop().slice(0, 120) || "file";
            if (prov === "google") { await googleUploadFile(store, user, fname, filePart.contentType, filePart.data, c.folder_id); ok = true; }
            else if (prov === "microsoft") { await msUploadFile(store, user, fname, filePart.data, c.folder_id); ok = true; }
          } catch (e) { ok = false; }
        }
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ ok }));
    }
    if (url.pathname === "/api/contacts/import" && req.method === "POST") {
      const body = await readBody(req);
      const recs = parseContactsImport(body.get("text") || "");
      const created = [];
      for (const r of recs.slice(0, 500)) { const a = addContact(user, r); if (a.created) created.push(a.contact); }
      saveStore(store);
      if (created.length) (async () => { for (const c of created) { if (await ensureLeadFolder(store, user, c)) saveStore(store); } })().catch(() => {});
      return redirect(res, "/app/leads");
    }
    if (url.pathname === "/api/contacts/edit" && req.method === "POST") {
      const body = await readBody(req);
      const c = contactsOf(user).find((x) => x.id === body.get("id"));
      if (c) {
        const name = (body.get("name") || "").trim();
        if (name) c.name = name;
        c.phone = (body.get("phone") || "").trim();
        c.email = (body.get("email") || "").trim();
        c.source = (body.get("source") || "").trim();
        c.note = (body.get("note") || "").trim();
        cleanStageWhy(c);
        try { runClientInfoCheck(user, Date.now(), { force: true }); } catch {}
        saveStore(store);
      }
      return redirect(res, "/app/leads" + (c && c.stage === "purchased" ? "?view=past" : ""));
    }
    if (url.pathname === "/api/contacts/contacted" && req.method === "POST") {
      const body = await readBody(req);
      const c = contactsOf(user).find((x) => x.id === body.get("id"));
      if (c) { c.is_new = false; c.contacted_at = new Date().toISOString(); leadTimeline(c, "call", "Marked contacted"); saveStore(store); }
      return redirect(res, body.get("back") === "home" ? "/app" : "/app/leads");
    }
    if (url.pathname === "/api/contacts/dismiss" && req.method === "POST") {
      const body = await readBody(req);
      user.contacts = contactsOf(user).filter((x) => x.id !== body.get("id"));
      try { runClientInfoCheck(user, Date.now(), { force: true }); } catch {}
      saveStore(store);
      return redirect(res, "/app/leads");
    }
    if (url.pathname === "/api/contacts/stage" && req.method === "POST") {
      const body = await readBody(req);
      const c = contactsOf(user).find((x) => x.id === body.get("id"));
      const stage = body.get("stage") || "";
      if (c && STAGE_LABELS[stage]) {
        c.stage = stage;
        c.stage_locked = true;
        c.stage_why = "You set this stage by hand.";
        c.is_new = false;
        if (stage === "purchased") c.purchased_at = new Date().toISOString();
        if (stage === "represented") queuePendingEmail(user, c, "welcome", "You marked them Represented, which means a signed representation contract.");
        if (stage === "purchased") queuePendingEmail(user, c, "review", "You marked them Past client, which means they closed.");
        leadTimeline(c, "stage", "Stage set to " + STAGE_LABELS[stage]);
        saveStore(store);
      }
      return redirect(res, stage === "purchased" && c ? `/app/deals?add=1&contact=${encodeURIComponent(c.id)}` : "/app/leads");
    }
    if (url.pathname === "/api/pending-email/send" && req.method === "POST") {
      const body = await readBody(req);
      const id = body.get("id");
      const p = (user.pending_emails || []).find((x) => x.id === id);
      let sent = false;
      if (p) {
        const c = contactsOf(user).find((x) => x.id === p.contact_id);
        const to = (c && c.email) || p.email;
        if (c && to) {
          const draft = p.kind === "welcome" ? welcomeEmail(user, c) : reviewEmail(user, c);
          try {
            await mailSendNew(store, user, to, draft.subject, draft.body);
            c[p.kind === "welcome" ? "welcome_state" : "review_state"] = "sent";
            c.contacted_at = new Date().toISOString(); leadTimeline(c, p.kind, (p.kind === "welcome" ? "Welcome" : "Review ask") + " email sent");
            user.pending_emails = user.pending_emails.filter((x) => x.id !== id);
            sent = true;
          } catch (e) { /* send failed; keep it pending so it keeps asking */ }
        }
      }
      saveStore(store);
      return sent
        ? flashRedirect(res, "/app/notifications", "Email sent")
        : flashRedirect(res, "/app/notifications", "That email did not send. It is still here. Check your email connection and tap Send it again.", true);
    }
    if (url.pathname === "/api/pending-email/skip" && req.method === "POST") {
      const body = await readBody(req);
      const id = body.get("id");
      const p = (user.pending_emails || []).find((x) => x.id === id);
      if (p) {
        const c = contactsOf(user).find((x) => x.id === p.contact_id);
        if (c) c[p.kind === "welcome" ? "welcome_state" : "review_state"] = "skipped";
        user.pending_emails = user.pending_emails.filter((x) => x.id !== id);
      }
      saveStore(store);
      return redirect(res, "/app/notifications");
    }
    if (url.pathname === "/api/contacts/delete" && req.method === "POST") {
      const body = await readBody(req);
      const id = body.get("id");
      user.contacts = contactsOf(user).filter((x) => x.id !== id);
      user.followups = user.followups.filter((f) => f.contact_id !== id);
      user.pending_emails = (user.pending_emails || []).filter((p) => p.contact_id !== id);
      try { runClientInfoCheck(user, Date.now(), { force: true }); } catch {}
      saveStore(store);
      return redirect(res, "/app/leads");
    }
    if (url.pathname === "/api/contacts/intro" && req.method === "POST") {
      const body = await readBody(req);
      const c = contactsOf(user).find((x) => x.id === body.get("id"));
      const text = (body.get("body") || "").trim();
      const key = c ? `intro:${c.id}` : "";
      if (!c || !c.email || !text) {
        if (c) { saveSendDraft(user, key, { body: text }); saveStore(store); }
        return flashRedirect(res, "/app/leads", !text ? "Write something first. Nothing was sent." : "That did not send. No email address is on file for them.", true);
      }
      try {
        await mailSendNew(store, user, c.email, c.note ? `About ${c.note}` : "Great to connect", text);
        c.is_new = false;
        c.contacted_at = new Date().toISOString();
        leadTimeline(c, "intro", "Intro email sent");
        clearSendDraft(user, key);
        saveStore(store);
        return flashRedirect(res, "/app/leads", "Intro email sent");
      } catch {
        saveSendDraft(user, key, { body: text });
        saveStore(store);
        return flashRedirect(res, "/app/leads", SEND_FAIL, true);
      }
    }
    if (url.pathname === "/api/contacts/email" && req.method === "POST") {
      const body = await readBody(req);
      const c = contactsOf(user).find((x) => x.id === body.get("id"));
      const text = (body.get("body") || "").trim();
      const kind = body.get("kind") === "checkin" ? "checkin" : "email";
      const label = kind === "checkin" ? "Check-in" : "Email";
      const subject = (body.get("subject") || "").trim() || `Message from ${user.name || "your agent"}`;
      const key = c ? `${kind}:${c.id}` : "";
      if (!c || !c.email || !text) {
        if (c) { saveSendDraft(user, key, { subject: (body.get("subject") || "").trim(), body: text }); saveStore(store); }
        return flashRedirect(res, "/app/leads", !text ? "Write something first. Nothing was sent." : "That did not send. No email address is on file for them.", true);
      }
      try {
        await mailSendNew(store, user, c.email, subject, text);
        c.contacted_at = new Date().toISOString();
        leadTimeline(c, kind, label + " email sent: " + subject);
        clearSendDraft(user, key);
        saveStore(store);
        return flashRedirect(res, "/app/leads", `${label} sent`);
      } catch {
        saveSendDraft(user, key, { subject: (body.get("subject") || "").trim(), body: text });
        saveStore(store);
        return flashRedirect(res, "/app/leads", SEND_FAIL, true);
      }
    }
    if (url.pathname === "/api/contacts/note" && req.method === "POST") {
      const body = await readBody(req);
      const c = contactsOf(user).find((x) => x.id === body.get("id"));
      const text = (body.get("text") || "").trim();
      if (c && text) { leadTimeline(c, "note", text); saveStore(store); }
      return flashRedirect(res, "/app/leads" + (c ? "#lead-" + c.id : ""), text ? "Note saved" : "Write a note first.", !text);
    }
    if (url.pathname === "/api/contacts/remind" && req.method === "POST") {
      const body = await readBody(req);
      const c = contactsOf(user).find((x) => x.id === body.get("id"));
      if (c) {
        let due = null;
        const date = (body.get("date") || "").trim();
        const days = parseInt(body.get("days"), 10);
        if (/^\d{4}-\d{2}-\d{2}$/.test(date)) due = wallToInstant(DEFAULT_TZ, date, "09:00");
        else if (isFinite(days) && days >= 1 && days <= 365) due = new Date(Date.now() + days * 86400000).toISOString();
        if (due) {
          const f = { id: crypto.randomUUID(), text: "Reach out to " + c.name, note: c.note || "", contact_id: c.id, due, done: false, created_at: new Date().toISOString() };
          user.followups.push(f);
          leadTimeline(c, "reminder", "Reminder set for " + new Date(due).toLocaleDateString("en-US", { timeZone: DEFAULT_TZ, month: "short", day: "numeric" }));
          if (user.prefs && user.prefs.followups_to_calendar) {
            try {
              const d = new Date(due);
              const day = d.toLocaleDateString("en-CA", { timeZone: DEFAULT_TZ });
              const time = d.toLocaleTimeString("en-GB", { timeZone: DEFAULT_TZ, hour: "2-digit", minute: "2-digit", hour12: false });
              const ev = await calAdd(store, user, { title: f.text, date: day, time, description: f.note || "" });
              if (ev && ev.id) f.calendar_event_id = ev.id;
            } catch {}
          }
          saveStore(store);
        }
      }
      return flashRedirect(res, "/app/leads" + (c ? "#lead-" + c.id : ""), "Reminder set");
    }
    if (url.pathname === "/api/contacts/auto" && req.method === "POST") {
      const body = await readBody(req);
      const c = contactsOf(user).find((x) => x.id === body.get("id"));
      if (c) { c.auto_emails = c.auto_emails === false ? true : false; leadTimeline(c, "auto", "Auto emails turned " + (c.auto_emails ? "on" : "off")); saveStore(store); }
      return flashRedirect(res, "/app/leads" + (c ? "#lead-" + c.id : ""), c && c.auto_emails ? "Auto emails on for this lead" : "Auto emails off for this lead");
    }
    if (url.pathname === "/api/contacts/cold" && req.method === "POST") {
      const body = await readBody(req);
      const c = contactsOf(user).find((x) => x.id === body.get("id"));
      if (c) { c.stage = "nurture"; c.stage_locked = true; c.is_new = false; leadTimeline(c, "stage", "Marked cold, moved to Nurture"); saveStore(store); }
      return flashRedirect(res, "/app/leads", "Marked cold. They are in Nurture now.");
    }
    if (url.pathname === "/api/leads/prefs" && req.method === "POST") {
      const body = await readBody(req);
      user.prefs = user.prefs || {};
      user.prefs.auto_checkin_suggest = !!body.get("auto_checkin_suggest");
      user.prefs.followups_to_calendar = !!body.get("followups_to_calendar");
      const gap = parseInt(body.get("auto_checkin_days"), 10);
      if (isFinite(gap) && gap >= 3 && gap <= 90) user.prefs.auto_checkin_days = gap;
      saveStore(store);
      return flashRedirect(res, "/app/leads", "Lead settings saved");
    }
    if (url.pathname === "/api/followups" && req.method === "POST") {
      const body = await readBody(req);
      const text = (body.get("text") || "").trim();
      const note = (body.get("note") || "").trim();
      const dueRaw = (body.get("due") || "").trim();
      let due = null;
      const dm = dueRaw.match(/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/);
      if (dm) { try { due = wallToInstant(DEFAULT_TZ, dm[1], dm[2]); } catch { due = null; } }
      const contactId = (body.get("contact_id") || "").trim();
      const contactOk = contactId && contactsOf(user).some((c) => c.id === contactId);
      if (text && contactOk) {
        const f = { id: crypto.randomUUID(), text, note, contact_id: contactId, due, done: false, created_at: new Date().toISOString() };
        user.followups.push(f);
        const fc = contactsOf(user).find((x) => x.id === contactId);
        if (fc) leadTimeline(fc, "reminder", "Follow-up set: " + text + (due ? " (" + new Date(due).toLocaleDateString("en-US", { timeZone: DEFAULT_TZ, month: "short", day: "numeric" }) + ")" : ""));
        if (due && user.prefs && user.prefs.followups_to_calendar) {
          try {
            const d = new Date(due);
            const ev = await calAdd(store, user, { title: text + (fc ? " (" + fc.name + ")" : ""), date: d.toLocaleDateString("en-CA", { timeZone: DEFAULT_TZ }), time: d.toLocaleTimeString("en-GB", { timeZone: DEFAULT_TZ, hour: "2-digit", minute: "2-digit", hour12: false }), description: note || "" });
            if (ev && ev.id) f.calendar_event_id = ev.id;
          } catch {}
        }
        saveStore(store);
      }
      return redirect(res, "/app/leads");
    }
    if (url.pathname === "/api/calendar/add" && req.method === "POST") {
      const body = await readBody(req);
      const title = (body.get("title") || "").trim();
      const date = (body.get("date") || "").trim();
      const time = (body.get("time") || "").trim();
      const cid = (body.get("cid") || "").trim();
      if (title && /^\d{4}-\d{2}-\d{2}$/.test(date)) {
        try {
          const [yy, ym, yd] = date.split("-").map(Number);
          const dayEvents = await calEventsOnDay(store, user, { year: yy, month: ym - 1, day: yd }).catch(() => []);
          const words = titleWords(title);
          for (const ev of dayEvents) {
            if ((ev.description || "").includes(DETAIL_MARKER)) continue;
            if (summaryMatches(ev.summary, words)) await calDelete(store, user, ev.id).catch(() => {});
          }
          await calAdd(store, user, { title, date, time });
          const cand = (user.candidates || []).find((c) => c.id === cid);
          if (cand) { cand.status = "added"; saveStore(store); }
        } catch {
          // Leave the candidate pending so the app keeps asking.
        }
      }
      return redirect(res, "/app/emails");
    }
    if (url.pathname === "/api/calendar/manual-add" && req.method === "POST") {
      const body = await readBody(req);
      const title = (body.get("title") || "").trim();
      const date = (body.get("date") || "").trim();
      const time = (body.get("time") || "").trim();
      const endTime = (body.get("end_time") || "").trim();
      if (title && /^\d{4}-\d{2}-\d{2}$/.test(date)) {
        await calAdd(store, user, { title, date, time: time || undefined, endTime: endTime || undefined }).catch(() => {});
        user.scan_cache = null;
        saveStore(store);
      }
      return redirect(res, "/app/calendar");
    }
    if (url.pathname === "/api/calendar/dismiss" && req.method === "POST") {
      const body = await readBody(req);
      const cand = (user.candidates || []).find((c) => c.id === (body.get("cid") || "").trim());
      if (cand) { cand.status = "dismissed"; saveStore(store); }
      return redirect(res, "/app/emails");
    }
    if (url.pathname === "/api/followups/toggle" && req.method === "POST") {
      const body = await readBody(req);
      const item = user.followups.find((f) => f.id === body.get("id"));
      if (item) {
        item.done = !item.done;
        if (item.done && item.calendar_event_id) { await calDelete(store, user, item.calendar_event_id).catch(() => {}); item.calendar_event_id = ""; }
        saveStore(store);
      }
      return redirect(res, "/app/leads");
    }
    if (url.pathname === "/api/ai/key" && req.method === "POST") {
      const body = await readBody(req);
      if (body.get("remove")) {
        user.ai_key = "";
        user.ai_key_hint = "";
      } else {
        const key = (body.get("key") || "").trim();
        if (key) { user.ai_key = key; user.ai_key_hint = key.slice(-4); }
      }
      saveStore(store);
      return redirect(res, "/app/connections");
    }
    if (url.pathname === "/api/ai/suggest" && req.method === "POST") {
      const body = await readBody(req);
      const mid = (body.get("mid") || "").trim();
      if (!user.ai_key) return redirect(res, "/app/connections");
      if (!user.suggestions) user.suggestions = {};
      if (mid) {
        try {
          const msg = await mailFull(store, user, mid);
          const s = await aiSuggestReply(user, msg);
          user.suggestions[mid] = { action: s.action, draft: s.draft, at: new Date().toISOString() };
        } catch (e) {
          user.suggestions[mid] = { error: "The AI service did not answer. Check your key on the Connections page and try again.", at: new Date().toISOString() };
        }
        saveStore(store);
      }
      return redirect(res, body.get("back") === "flow" ? "/app/flow" : `/app/emails#mail-${mid}`);
    }
    if (url.pathname === "/api/ai/send" && req.method === "POST") {
      const body = await readBody(req);
      const mid = (body.get("mid") || "").trim();
      const text = (body.get("body") || "").trim();
      const backFlow = body.get("back") === "flow";
      const back = backFlow ? "/app/flow" : "/app/emails";
      if (!mid || !text) return flashRedirect(res, back, "Write something first. Nothing was sent.", true);
      try {
        const msg = await mailFull(store, user, mid);
        await mailReply(store, user, msg, text);
        if (user.suggestions) delete user.suggestions[mid];
        if (backFlow) {
          if (!user.flow_done) user.flow_done = [];
          if (!user.flow_done.includes(mid)) user.flow_done.push(mid);
          await mailMarkRead(store, user, mid).catch(() => {});
        }
        saveStore(store);
        return flashRedirect(res, back, "Reply sent");
      } catch {
        // Keep the user's edited words in the suggestion so they can retry.
        user.suggestions = user.suggestions || {};
        user.suggestions[mid] = { ...(user.suggestions[mid] || {}), draft: text, send_failed: true, at: new Date().toISOString() };
        saveStore(store);
        return flashRedirect(res, back, SEND_FAIL, true);
      }
    }
    if (url.pathname === "/api/ai/dismiss" && req.method === "POST") {
      const body = await readBody(req);
      const mid = (body.get("mid") || "").trim();
      if (user.suggestions && mid) { delete user.suggestions[mid]; saveStore(store); }
      return redirect(res, "/app/emails");
    }
    if (url.pathname === "/api/emails/reply" && req.method === "POST") {
      const body = await readBody(req);
      const mid = (body.get("mid") || "").trim();
      const text = (body.get("body") || "").trim();
      const key = `reply:${mid}`;
      if (!mid || !text) {
        if (mid) { saveSendDraft(user, key, { body: text }); saveStore(store); }
        return flashRedirect(res, `/app/emails#mail-${mid}`, "Write something first. Nothing was sent.", true);
      }
      try {
        const msg = await mailFull(store, user, mid);
        await mailReply(store, user, msg, text);
        if (!user.flow_done) user.flow_done = [];
        if (!user.flow_done.includes(mid)) user.flow_done.push(mid);
        if (user.suggestions) delete user.suggestions[mid];
        user.scan_cache = null;
        clearSendDraft(user, key);
        await mailMarkRead(store, user, mid).catch(() => {});
        saveStore(store);
        return flashRedirect(res, "/app/emails", "Reply sent");
      } catch {
        saveSendDraft(user, key, { body: text });
        saveStore(store);
        return flashRedirect(res, `/app/emails#mail-${mid}`, SEND_FAIL, true);
      }
    }
    if (url.pathname === "/api/emails/skip" && req.method === "POST") {
      const body = await readBody(req);
      const mid = (body.get("mid") || "").trim();
      if (mid) {
        addSnooze(user, mid);
        user.scan_cache = null;
        saveStore(store);
      }
      return redirect(res, "/app/emails");
    }
    if (url.pathname === "/api/emails/unskip" && req.method === "POST") {
      const body = await readBody(req);
      const mid = (body.get("mid") || "").trim();
      if (mid) { removeSnooze(user, mid); user.scan_cache = null; saveStore(store); }
      return redirect(res, "/app/emails");
    }
    if (url.pathname === "/api/emails/read" && req.method === "POST") {
      const body = await readBody(req);
      const mid = (body.get("mid") || "").trim();
      if (mid) {
        if (!user.flow_done) user.flow_done = [];
        if (!user.flow_done.includes(mid)) user.flow_done.push(mid);
        if (user.flow_done.length > 200) user.flow_done = user.flow_done.slice(-200);
        removeSnooze(user, mid);
        saveStore(store);
        mailMarkRead(store, user, mid).catch(() => {});
      }
      return redirect(res, "/app/emails");
    }
    if (url.pathname === "/api/flow/done" && req.method === "POST") {
      const body = await readBody(req);
      const mid = (body.get("mid") || "").trim();
      if (mid) {
        if (!user.flow_done) user.flow_done = [];
        if (!user.flow_done.includes(mid)) user.flow_done.push(mid);
        if (user.flow_done.length > 200) user.flow_done = user.flow_done.slice(-200);
        removeSnooze(user, mid);
        if (user.suggestions) delete user.suggestions[mid];
        saveStore(store);
        await mailMarkRead(store, user, mid).catch(() => {});
      }
      return redirect(res, "/app/flow");
    }
    if (url.pathname === "/api/flow/skip" && req.method === "POST") {
      const body = await readBody(req);
      const mid = (body.get("mid") || "").trim();
      if (mid) { addSnooze(user, mid); saveStore(store); }
      return redirect(res, "/app/flow");
    }
    if (url.pathname === "/api/flow/reset" && req.method === "POST") {
      user.flow_skips = [];
      saveStore(store);
      return redirect(res, "/app/flow");
    }

    const appPaths = ["/app", "/app/emails", "/app/calendar", "/app/leads", "/app/calculator", "/app/receipts", "/app/connections", "/app/flow", "/app/files", "/app/settings", "/app/ooo", "/app/notifications", "/app/deals", "/app/brief"];
    if (appPaths.includes(url.pathname)) {
      const tabbarFor = (p) => {
        const key = p === "/app" || p === "/app/notifications" || p === "/app/brief" ? "today" : p === "/app/emails" || p === "/app/flow" ? "emails" : p === "/app/calendar" ? "calendar" : p === "/app/leads" ? "leads" : "more";
        const tab = (href, icon, label, k) => `<a href="${href}"${key === k ? ` class="on"` : ""}><span class="tic2">${icon}</span>${label}</a>`;
        return `<nav class="tabbar">${tab("/app", "🏠", "Today", "today")}${tab("/app/emails", "📧", "Emails", "emails")}${tab("/app/calendar", "📅", "Calendar", "calendar")}${tab("/app/leads", "🎯", "Leads", "leads")}${tab("/app/settings", "⚙️", "More", "more")}</nav>`;
      };
      const renewal = sessionRenewalCookie(session);
      const sendApp = (html) => sendHtml(res, 200, html.replace("</body>", `${tabbarFor(url.pathname)}</body>`), renewal ? { "Set-Cookie": renewal } : {});
      const needsData = url.pathname !== "/app/leads" && url.pathname !== "/app/connections" && url.pathname !== "/app/flow" && url.pathname !== "/app/files" && url.pathname !== "/app/settings" && url.pathname !== "/app/ooo" && url.pathname !== "/app/receipts" && url.pathname !== "/app/deals";
      let events = [], emails = [], candidates = [], dataError = "";
      if (needsData) {
        try {
          const cache = user.scan_cache;
          if (cache && cache.day === briefDayKey() && Date.now() - cache.at < 60000 && Array.isArray(cache.emails)) {
            emails = cache.emails; candidates = cache.candidates || [];
            // Calendar is source of truth, always fresh so adds/deletes show
            // on the next load, never served from the scan cache.
            if (serviceConnected(user, "calendar")) {
              events = await calToday(store, user).catch(() => cache.events || []);
              user.scan_cache = { ...cache, events };
              saveStore(store);
            } else events = cache.events || [];
          } else if (url.pathname === "/app/brief") {
            // Brief only asks connected services, so a brand-new user gets
            // connect guidance instead of a load error.
            if (serviceConnected(user, "calendar")) events = await calToday(store, user).catch((e) => { dataError = String(e.message || e); return []; });
            if (serviceConnected(user, "mail")) {
              emails = await mailHighlights(store, user).catch((e) => { dataError = dataError || String(e.message || e); return []; });
              candidates = await emailEventCandidates(store, user).catch(() => []);
            }
            if (serviceConnected(user, "calendar") && serviceConnected(user, "mail") && !dataError) {
              user.scan_cache = { at: Date.now(), day: briefDayKey(), events, emails, candidates };
              saveStore(store);
            }
          } else {
            // Only ask connected services. A brand-new or disconnected user
            // gets connect guidance, not a misleading load error.
            const calP = serviceConnected(user, "calendar") ? calToday(store, user) : Promise.resolve([]);
            const mailP = serviceConnected(user, "mail") ? mailHighlights(store, user) : Promise.resolve([]);
            [events, emails] = await Promise.all([calP, mailP]);
            candidates = serviceConnected(user, "mail") ? await emailEventCandidates(store, user).catch(() => []) : [];
            user.scan_cache = { at: Date.now(), day: briefDayKey(), events, emails, candidates };
            saveStore(store);
          }
        } catch (e) {
          dataError = String(e.message || e);
        }
      }
      const fmtTime = (ev) => {
        const s = ev.start?.dateTime || ev.start?.date || "";
        if (!s) return "";
        if (!s.includes("T")) return "All day";
        return new Date(s).toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit", timeZone: DEFAULT_TZ });
      };
      const senderName = (from) => {
        const n = plain(from).split("<")[0].trim();
        return n || plain(from).replace(/<[^>]*>/g, "").trim() || "someone";
      };
      const fmtMailDate = (dstr) => {
        const d = new Date(dstr);
        if (!dstr || isNaN(d)) return "";
        return d.toLocaleString("en-US", { weekday: "short", hour: "numeric", minute: "2-digit", timeZone: DEFAULT_TZ });
      };
      const open = user.followups.filter((f) => !f.done);
      const activeLeads = (user.contacts || []).filter((c) => c.stage !== "purchased");
      const done = user.followups.filter((f) => f.done);
      const nowMs = Date.now();
      const dueLabel = (f) => (f.due ? new Date(f.due).toLocaleString("en-US", { weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: DEFAULT_TZ }) : "");
      const dueNow = open.filter((f) => f.due && new Date(f.due).getTime() <= nowMs).sort((a, b) => new Date(a.due) - new Date(b.due));
      const openSorted = [...open].sort((a, b) => {
        const ad = a.due ? new Date(a.due).getTime() : Infinity;
        const bd = b.due ? new Date(b.due).getTime() : Infinity;
        return ad - bd;
      });
      const autoAdded = (user.candidates || []).filter((c) => c.status === "auto_added").slice(-5).reverse();
      let pendChanged = false;
      for (const m of emails) {
        const subj = m.subject || "";
        const from = m.from || "";
        if (!/representation/i.test(subj)) continue;
        if (!/completed|complete|signed|executed/i.test(subj) && !/clickcontracts|docusign|dotloop|skyslope/i.test(from)) continue;
        for (const c of contactsOf(user)) {
          if (c.stage === "purchased" || c.welcome_state) continue;
          const nm = (c.name || "").replace(/\s*\(Test\)\s*/gi, "").trim().toLowerCase();
          if (nm.length > 3 && subj.toLowerCase().includes(nm)) { if (queuePendingEmail(user, c, "welcome", "A signed representation contract for them showed up in your email.")) pendChanged = true; }
        }
      }
      if (pendChanged) saveStore(store);
      try { if (runClientInfoCheck(user).ran) saveStore(store); } catch {}
      const notes = [];
      const newLeadsList = contactsOf(user).filter((c) => c.is_new && c.stage !== "purchased");
      for (const c of newLeadsList) {
        notes.push({ href: `/app/leads#lead-${esc(c.id)}`, src: "Lead", fp: `lead:${c.id}`, title: `New lead: ${c.name}`, sub: `${c.source ? sourceInfo(c.source).label : "New lead"}${c.note ? ` · ${c.note}` : ""}` });
      }
      for (const chk of (user.client_checks || []).filter((x) => x.status === "pending")) {
        notes.push({ href: `/app/notifications#cc-${esc(chk.id)}`, src: "Client check", fp: `cc:${chk.id}:${chk.fingerprint || chk.detail || ""}`, title: chk.title, sub: chk.detail });
      }
      for (const sug of (user.lead_suggestions || []).filter((x) => x.status === "pending")) {
        notes.push({ href: `/app/notifications#ls-${esc(sug.id)}`, src: "Possible lead", fp: `ls:${sug.id}`, title: `Possible new lead from ${sug.source}`, sub: sug.evidence || sug.subject || "" });
      }
      for (const sug of (user.inspection_suggestions || []).filter((x) => x.status === "pending")) {
        notes.push({ href: `/app/notifications#insp-${esc(sug.id)}`, src: "Deal", fp: `insp:${sug.id}`, title: `Inspection deadline ${sug.date} found in email`, sub: sug.why || sug.evidence || "" });
      }
      for (const x of dealDueSoon(user, 7)) {
        notes.push({ href: "/app/deals", src: "Deal deadline", fp: `deal:${x.deal.id}:${x.key}:${x.date}`, when: x.date, title: `${x.overdue ? "Overdue: " : ""}${x.label} ${x.date}`, sub: `${x.deal.property || x.deal.client_name || "Deal"}` });
      }
      for (const p of user.pending_emails || []) {
        notes.push({ href: `/app/notifications#pe-${esc(p.id)}`, src: p.kind === "welcome" ? "Welcome" : "Review", fp: `pe:${p.id}`, title: p.kind === "welcome" ? `Send the welcome email to ${p.name}?` : `Ask ${p.name} for a review?`, sub: p.why || (p.kind === "welcome" ? "They signed a representation contract." : "They closed."), kind: "pending_email", pid: p.id });
      }
      for (const f of dueNow) {
        notes.push({ href: "/app/leads", src: "Follow-up", fp: `fu:${f.id || f.text}:${f.due || ""}`, when: dueLabel(f), title: `Follow-up due: ${f.text}`, sub: `${dueLabel(f)}${f.note ? ` · ${f.note}` : ""}` });
      }
      for (const c of candidates) {
        notes.push({ href: `/app/emails#cand-${esc(c.id)}`, src: "Calendar", fp: `cand:${c.id}`, when: c.label || "", title: `Email from ${senderName(c.from)}, add to calendar?`, sub: `${plain(c.title)} · ${c.label}` });
      }
      const doneIdSet = new Set(user.flow_done || []);
      const snoozeIds = snoozeIdSet(user);
      for (const m of filterPromoMail(user, emails).visible.filter((e) => e.unread && !doneIdSet.has(e.id) && !snoozeIds.has(e.id) && !AUTOMATED_FROM.test(e.from)).slice(0, 10)) {
        notes.push({ href: `/app/emails#mail-${esc(m.id)}`, src: "Email", fp: `mail:${m.id}`, when: fmtMailDate(m.date), title: `New email from ${senderName(m.from)}`, sub: m.subject, kind: "email", view: mailViewLink(user, m.id) });
      }
      const clearedSet = new Set(Array.isArray(user.cleared_notifications) ? user.cleared_notifications : []);
      const seenFp = new Set();
      const visibleNotes = notes.filter((n) => {
        n.fp = n.fp || `${n.href}|${n.title}`;
        if (seenFp.has(n.fp)) return false;
        seenFp.add(n.fp);
        return !clearedSet.has(n.fp);
      });
      notes.length = 0; notes.push(...visibleNotes);
      const bellHtml = `<div class="bellwrap"><button class="bellbtn" type="button" id="bellbtn" aria-label="Notifications${notes.length ? `, ${notes.length} waiting` : ""}" aria-haspopup="true" aria-expanded="false">🔔${notes.length ? `<span class="bellbadge">${notes.length > 99 ? "99+" : notes.length}</span>` : ""}</button><div class="bellpanel" id="bellpanel" hidden role="menu" aria-label="Notifications">
        <div class="bellhead"><strong>Notifications</strong><a href="/app/notifications">Open all</a></div>
        ${notes.length ? notes.map((n) => `<a class="bellitem" role="menuitem" href="${n.href}"><span class="bellsrc">${esc(n.src || "Update")}</span><span class="belltitle">${esc(n.title)}</span>${n.sub ? `<span class="bellsub">${esc(String(n.sub).slice(0, 180))}</span>` : ""}${n.when ? `<span class="belltime">${esc(n.when)}</span>` : ""}</a>`).join("") : `<span class="bellitem">No notifications waiting</span>`}
        ${notes.length ? `<form class="bellclear" method="post" action="/api/notifications/clear">${notes.map((n) => `<input type="hidden" name="fp" value="${esc(n.fp)}">`).join("")}<input type="hidden" name="back" value="${esc(url.pathname)}"><button class="btn" type="submit" style="width:100%">Clear notifications</button><span class="bellsub" style="margin-top:6px">Clearing only hides these alerts. Leads, clients, and deals stay in the app, and anything actionable is still on the Notifications page.</span></form>` : ""}
      </div></div><script>(function(){var b=document.getElementById("bellbtn"),p=document.getElementById("bellpanel");if(!b||!p)return;b.addEventListener("click",function(e){e.stopPropagation();var open=p.hidden;p.hidden=!open;b.setAttribute("aria-expanded",open?"true":"false");});p.addEventListener("click",function(e){e.stopPropagation();});document.addEventListener("click",function(){p.hidden=true;b.setAttribute("aria-expanded","false");});document.addEventListener("keydown",function(e){if(e.key==="Escape"){p.hidden=true;b.setAttribute("aria-expanded","false");}});})();</script>`;
      const head = (title) => `
        <div class="row" style="align-items:center"><a class="back" href="/app">&larr; Home</a><span style="display:flex;align-items:center;gap:12px"><a class="brandrow" href="/app"><img src="/logo.webp" alt="">Agent Assistant</a>${bellHtml}</span></div>
        <h1>${title}</h1>`;
      const quotaHit = /quota|rate_limit|rate limit|429/i.test(dataError);
      const authHit = /refresh failed: (400|401)|invalid_grant|google api (401|403)|microsoft (token failed|api) (400|401|403)|unauthorized|invalid_client/i.test(dataError);
      const reconnectHref = providerFor(user, "mail") === "microsoft" || providerFor(user, "calendar") === "microsoft" ? "/auth/microsoft" : "/connect/google";
      const reconnectLabel = reconnectHref === "/auth/microsoft" ? "Reconnect Microsoft" : "Reconnect Google";
      const errCard = dataError ? `<div class="card"><strong>${quotaHit ? "Google needs a breather." : authHit ? "Your account connection needs renewing." : "Could not load your data."}</strong><br><span class="muted">${quotaHit ? "Google is asking the app to slow down for a minute. Your mail is fine, wait a moment and refresh. No need to sign in again." : authHit ? "Google or Microsoft is no longer accepting the saved connection, which happens when a sign-in expires or access is revoked. Reconnect once and your mail and calendar will load again. Nothing in the app is lost." : "Your mail and calendar could not be reached just now. Give it a moment and refresh. If it keeps happening, reconnect your account and it should clear."}</span>${quotaHit ? "" : `<div class="acts"><a class="btn primary" href="${reconnectHref}">${reconnectLabel}</a><a class="btn" href="/app/connections">Open Connections</a></div>`}</div>` : "";

      if (url.pathname === "/app") {
        const badge = (n) => (n > 0 ? `<span class="badge">${n}</span>` : "");
        const tzNow = new Date();
        const dateLine = tzNow.toLocaleDateString("en-US", { weekday: "long", month: "short", day: "numeric", timeZone: DEFAULT_TZ });
        const hourNow = Number(tzNow.toLocaleString("en-US", { hour: "numeric", hour12: false, timeZone: DEFAULT_TZ })) % 24;
        const greeting = hourNow < 12 ? "Good morning" : hourNow < 18 ? "Good afternoon" : "Good evening";
        const firstName = esc((user.name || user.email || "there").split(" ")[0]);
        const nowMs2 = Date.now();
        const showingsToday = todaysShowings(user, events, Date.now(), { calendarTruth: serviceConnected(user, "calendar") && !dataError });
        const showingCard = `<h2>Today's showings · ${esc(dateLine)}</h2>` + (showingsToday.length ? showingsToday.map((sh) => {
          const maps = `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(sh.address)}`;
          return `<div class="card"><strong>${esc(fmtTime(sh.ev))} · ${esc(sh.address)}</strong>${sh.buyer ? `<br><span class="muted">Buyer: ${esc(sh.buyer)}</span>` : ""}${sh.lock ? `<br>🔑 Access: <strong>${esc(sh.lock)}</strong>` : `<br><span class="muted">No access info on file. ShowingTime confirmations add it on their own. If this showing was set up another way, paste the lockbox or access info here once and it will show on the card.</span><form method="post" action="/api/showing/access" data-done="Access info saved" style="display:flex;gap:8px;margin-top:6px"><input type="hidden" name="key" value="${esc(sh.key)}"><input type="text" name="access" placeholder="Lockbox combination, keypad, alarm..." style="flex:1"><button class="btn" type="submit">Save</button></form>`}${sh.directions ? `<br><span class="muted">${esc(sh.directions)}</span>` : ""}${sh.notes ? `<br><span class="muted">${esc(sh.notes)}</span>` : ""}<br><a class="btn" href="${maps}" target="_blank" rel="noopener" style="margin-top:8px">Directions</a></div>`;
        }).join("") : `<div class="card"><span class="muted">☀️ No showings, Enjoy your day</span></div>`);
        const overlaps = (user.prefs || {}).overlap_warnings_optin === true ? overlapPairs(events) : [];
        const overlapCard = overlaps.length ? `<div class="card"><strong>⚠️ Overlapping events today</strong>${overlaps.map(([a, b]) => `<br><span class="muted">${esc(fmtTime(a))} ${esc(a.summary || "(no title)")} overlaps ${esc(fmtTime(b))} ${esc(b.summary || "(no title)")}</span>`).join("")}<br><span class="muted">You can turn these warnings off in Settings.</span></div>` : "";
        const dealDue = dealDueSoon(user, 7);
        const dealDueCard = dealDue.length ? `<h2>Deal deadlines</h2>` + dealDue.map((x) => `<div class="card"><strong>${x.overdue ? "⚠️ Overdue: " : ""}${esc(x.label)} · ${esc(x.date)}</strong><br><span class="muted">${esc(x.deal.property || x.deal.client_name || "Deal")}${x.deal.client_name && x.deal.property ? " · " + esc(x.deal.client_name) : ""}</span><form class="ifl" method="post" action="/api/deals/checklist" data-done="Marked done"><input type="hidden" name="id" value="${esc(x.deal.id)}"><input type="hidden" name="key" value="${esc(x.key)}"><input type="hidden" name="back" value="home"><button class="btn" type="submit" style="margin-left:8px">Done</button></form></div>`).join("") : "";
        const openDeals = dealsOf(user).filter((d) => d.status !== "closed");
        const expectedShare = openDeals.reduce((sum, d) => sum + dealMath(user, d).share, 0);
        const eventsLeft = events.filter((ev) => {
          const endIso = (ev.end && (ev.end.dateTime || ev.end.date)) || "";
          const startIso = (ev.start && (ev.start.dateTime || ev.start.date)) || "";
          const iso = endIso || startIso;
          if (!iso) return true;
          if (!iso.includes("T")) return true;
          const t = new Date(iso).getTime();
          return isNaN(t) || t > nowMs2;
        });
        // Next 4 hours, from this exact moment. Pull tomorrow too when the
        // window crosses midnight or nothing is left today, so the glance
        // and the next-event line stay true late at night.
        let forecastEvents = events;
        const fcEnd = nowMs2 + 4 * 3600000;
        if (serviceConnected(user, "calendar") && (briefDayKey(fcEnd) !== briefDayKey(nowMs2) || !events.some((ev) => ev.start && ev.start.dateTime && new Date(ev.start.dateTime).getTime() >= nowMs2))) {
          try {
            const tk = briefShiftDay(briefDayKey(nowMs2), 1);
            const byDayF = await calMonth(store, user, Number(tk.slice(0, 4)), Number(tk.slice(5, 7)));
            forecastEvents = [...events, ...(byDayF[tk] || [])];
          } catch {}
        }
        const fc = forecastWindow(forecastEvents, nowMs2);
        const fcTime = (ms) => new Date(ms).toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit", timeZone: DEFAULT_TZ });
        const fcGapBefore = new Map(fc.gaps.filter((g) => g.before).map((g) => [g.before, g]));
        const fcTailGap = fc.gaps.find((g) => !g.before);
        const fcOverlaps = (user.prefs || {}).overlap_warnings_optin === true ? overlapPairs(fc.timed.map((x) => x.ev)) : [];
        const forecastCard = !serviceConnected(user, "calendar")
          ? `<h2>Next 4 hours</h2>` + connectCard("Connect Google Calendar or Outlook to see your next 4 hours.", "Connect it on Connections and this section shows what is coming up from right now, rolling forward every hour.", "calendar")
          : `<div class="card forecast"><strong>🕐 Next 4 hours</strong> <span class="muted">${esc(fcTime(fc.start))} to ${esc(fcTime(fc.end))}</span>`
            + (() => { const ad = dedupeAllDay(fc.allDay); return ad.length ? `<br><span class="muted">📌 All day:</span>` + ad.slice(0, 3).map((ev) => `<br><span class="muted">• ${esc(ev.summary)}</span>`).join("") + (ad.length > 3 ? `<br><span class="muted">+${ad.length - 3} more all-day</span>` : "") : ""; })()
            + (fc.timed.length ? `<div class="timeline">` + fc.timed.map((x) => {
                const sh = showingInfo(user, x.ev);
                const gap = fcGapBefore.get(x.ev);
                const gapHtml = gap ? `<div class="gapline">☕ ${esc(briefGapLabel(gap.mins))} ${gap.from <= fc.start ? "right now" : "before this"}</div>` : "";
                const when = `${x.now ? `<span class="nowline">Now</span> · ` : ""}${esc(fcTime(x.s))} to ${esc(fcTime(x.e))}`;
                if (sh) return `${gapHtml}<div class="titem showing"><span class="ttime">${when}</span><br><strong>🏠 Showing: ${esc(sh.address)}</strong>${sh.buyer ? `<br><span class="muted">With: ${esc(sh.buyer)}</span>` : ""}${sh.lock ? `<br>🔑 Access: <strong>${esc(sh.lock)}</strong>` : ""}</div>`;
                return `${gapHtml}<div class="titem"><span class="ttime">${when}</span><br><strong>${esc(x.ev.summary || "(no title)")}</strong>${x.ev.location ? `<br><span class="muted">📍 ${esc(x.ev.location)}</span>` : ""}</div>`;
              }).join("") + `</div>` + (fcTailGap ? `<div class="gapline">☕ ${esc(briefGapLabel(fcTailGap.mins))} after that</div>` : "")
              : `<br><span class="muted">Nothing scheduled in the next 4 hours.${fc.nextAfter ? ` Next up: ${esc(fc.nextAfter.ev.summary || "(no title)")} at ${esc(fcTime(fc.nextAfter.s))}.` : ""}</span>`)
            + (fcOverlaps.length ? `<br><span class="muted">⚠️ Overlapping: ${fcOverlaps.map(([a, b]) => `${esc(a.summary || "(no title)")} and ${esc(b.summary || "(no title)")}`).join("; ")}</span>` : "")
            + `</div><script>(function(){var now=new Date();var next=new Date(now);next.setMinutes(0,5,0);next.setHours(next.getHours()+1);setTimeout(function(){var a=document.activeElement;var typing=a&&/INPUT|TEXTAREA|SELECT/.test(a.tagName);if(!typing&&!document.hidden)location.reload();},Math.max(5000,next-now));})();</script>`;
        return sendApp(page("Today", `
        <div class="toprow"><div><p class="eyebrow">${esc(dateLine)}</p>
        <h1>${greeting}, ${firstName}</h1></div>${bellHtml}</div>
        <p class="muted">${notes.length ? `${notes.length} thing${notes.length === 1 ? "" : "s"} need${notes.length === 1 ? "s" : ""} you. The rest is handled.` : "Here is your day at a glance."} <a href="/auth/signout">Sign out</a></p>
        ${errCard}
        ${notes.length ? `<div class="ghostwrap"><img class="ghostwave" id="ghost" src="/logo.webp" alt="Your assistant"><a class="banner" href="${notes[0].href}"><span class="btitle">${esc(notes[0].title)}</span><br><span class="muted">${esc(notes[0].sub)}</span>${notes.length > 1 ? `<br><span class="muted">+${notes.length - 1} more waiting</span>` : ""}</a></div><script>(function () { var g = document.getElementById("ghost"); if (!g) return; if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return; var moves = ["move-wave", "move-bounce", "move-tip"]; function play() { var m = moves[Math.floor(Math.random() * moves.length)]; g.classList.remove("move-wave", "move-bounce", "move-tip"); void g.offsetWidth; g.classList.add(m); setTimeout(play, 2600 + Math.random() * 3400); } setTimeout(play, 700); })();</script>` : `<div class="banner allclear"><span class="btitle">All caught up</span><br><span class="muted">Nothing needs you right now.</span></div>`}
        ${forecastCard}
        ${showingCard}
        ${overlapCard}
        ${dealDueCard}
        <div class="tiles">
          <a class="tile" href="/app/emails">${badge(candidates.length)}<div class="tic">📧</div><div class="tname">Emails</div><div class="tsub">${!serviceConnected(user, "mail") ? "Connect Gmail or Outlook to work your inbox and catch new leads" : candidates.length ? `${candidates.length} waiting on your answer` : "Invites and scheduling offers"}</div></a>
          <a class="tile" href="/app/brief"><div class="tic">☀️</div><div class="tname">Daily Brief</div><div class="tsub">Your whole day on one easy page</div></a>
          <a class="tile" href="/app/leads">${badge(newLeadsList.length + dueNow.length)}<div class="tic">🎯</div><div class="tname">Leads</div><div class="tsub">${newLeadsList.length ? `${newLeadsList.length} new lead${newLeadsList.length === 1 ? "" : "s"}` : dueNow.length ? `${dueNow.length} follow-up${dueNow.length === 1 ? "" : "s"} due now` : activeLeads.length ? `${activeLeads.length} lead${activeLeads.length === 1 ? "" : "s"}` : "No leads yet"}</div></a>
          <a class="tile" href="/app/calendar">${badge(eventsLeft.length)}<div class="tic">📅</div><div class="tname">Calendar</div><div class="tsub">${!serviceConnected(user, "calendar") ? "Connect Google Calendar or Outlook to keep showings and deadlines in sync" : events.length === 0 ? "No events today" : eventsLeft.length ? `${eventsLeft.length} event${eventsLeft.length === 1 ? "" : "s"} left today` : "All done today"}</div></a>
          <a class="tile" href="/app/receipts"><div class="tic">🧾</div><div class="tname">Receipts</div><div class="tsub">${serviceConnected(user, "files") ? "Snap, save, track expenses" : "Connect Google Drive or OneDrive to save and organize receipt photos"}</div></a>
          <a class="tile" href="/app/files"><div class="tic">📁</div><div class="tname">Files</div><div class="tsub">${serviceConnected(user, "files") ? `Your app folder in ${providerFor(user, "files") === "microsoft" ? "OneDrive" : "Google Drive"}` : "Connect Google Drive to organize all of your clients' files"}</div></a>
          <a class="tile" href="/app/calculator"><div class="tic">🧮</div><div class="tname">Commission calculator</div><div class="tsub">Price, split, and tax in seconds</div></a>
          <a class="tile" href="/app/deals">${badge(openDeals.length)}<div class="tic">💰</div><div class="tname">Deals and money</div><div class="tsub">${openDeals.length ? `${moneyFmt(expectedShare)} expected from ${openDeals.length} open deal${openDeals.length === 1 ? "" : "s"}` : "Track deals, splits, and tax set-aside"}</div></a>
          <a class="tile" href="/app/connections"><div class="tic">🔗</div><div class="tname">Connections</div><div class="tsub">${esc([googleConnected(user) ? "Google" : "", msConnected(user) ? "Microsoft" : ""].filter(Boolean).join(" and ") || "Nothing yet. Connect Google or Microsoft")} connected${user.ai_key ? " · AI too" : ""}</div></a>
          <a class="tile" href="https://agent.showingtime.com" target="_blank" rel="noopener"><div class="stlogo">Showing<span>Time</span></div><div class="tname">Schedule a showing</div><div class="tsub">Sign into ShowingTime to schedule showings</div></a>
          <a class="tile wide" href="https://web.whatsapp.com/" target="_blank" rel="noopener"><div class="tic">💬</div><div class="tname">Text messages</div><div class="tsub">Sign into WhatsApp to text your clients</div></a>
          <a class="tile wide" href="/app/settings"><div class="tic">⚙️</div><div class="tname">Settings</div><div class="tsub">Notifications, replies, out of office</div></a>
        </div>
      `));
      }


      if (url.pathname === "/app/brief") {
        const dayKey = briefDayKey();
        const tomorrowKey = briefShiftDay(dayKey, 1);
        const dateHead = new Date(dayKey + "T12:00:00Z").toLocaleDateString("en-US", { weekday: "long", month: "long", day: "numeric", timeZone: "UTC" });
        const tomorrowHead = new Date(tomorrowKey + "T12:00:00Z").toLocaleDateString("en-US", { weekday: "long", month: "short", day: "numeric", timeZone: "UTC" });
        const calOn = serviceConnected(user, "calendar");
        const mailOn = serviceConnected(user, "mail");
        const todayEv = briefEventsForDay(events, dayKey);
        const allDay = dedupeAllDay(todayEv.filter((ev) => !(ev.start && ev.start.dateTime)));
        const timed = todayEv.filter((ev) => ev.start && ev.start.dateTime);
        const gaps = briefGaps(timed);
        const showings = todayEv.map((ev) => showingInfo(user, ev)).filter(Boolean);
        const showingKeys = new Set(showings.map((sh) => sh.key));
        const overlaps = (user.prefs || {}).overlap_warnings_optin === true ? overlapPairs(timed) : [];
        const dealDue = dealDueSoon(user, 7);
        const clientFlags = (user.client_checks || []).filter((x) => x.status === "pending");
        const leadSugs = (user.lead_suggestions || []).filter((x) => x.status === "pending");
        const inspSugs = (user.inspection_suggestions || []).filter((x) => x.status === "pending");
        const pendEmails = user.pending_emails || [];
        const doneSetB = new Set(user.flow_done || []);
        const snoozeB = snoozeIdSet(user);
        const briefMail = filterPromoMail(user, emails); const unread = briefMail.visible.filter((m) => m.unread && !doneSetB.has(m.id) && !snoozeB.has(m.id));
        const importantAuto = /(followupboss|zillow|realtor\.com|homes\.com|clickcontracts|docusign|title|closing|showingtime)/i;
        const needMail = [...unread.filter((m) => !AUTOMATED_FROM.test(m.from)), ...unread.filter((m) => AUTOMATED_FROM.test(m.from) && importantAuto.test(m.from + " " + m.subject))].slice(0, 8);
        const needCount = needMail.length + candidates.length + newLeadsList.length + leadSugs.length + clientFlags.length + pendEmails.length + inspSugs.length + dueNow.length;
        const firstTimed = timed[0];
        const longestGap = gaps.length ? Math.max(...gaps.map((g) => g.mins)) : 0;
        const summaryBits = [];
        if (!calOn) summaryBits.push("Connect your calendar and this page fills in with your day.");
        else if (!todayEv.length) summaryBits.push("Nothing on your calendar today. A clear day.");
        else {
          summaryBits.push(`${todayEv.length} thing${todayEv.length === 1 ? "" : "s"} on your calendar today${firstTimed ? `, first at ${fmtTime(firstTimed)}` : ""}.`);
          if (showings.length) summaryBits.push(`${showings.length} showing${showings.length === 1 ? "" : "s"}.`);
          if (allDay.length) summaryBits.push(`${allDay.length} all-day deadline${allDay.length === 1 ? "" : "s"}.`);
          if (longestGap) summaryBits.push(`Longest open stretch: ${briefGapLabel(longestGap).replace(" free", "")}.`);
        }
        if (needCount) summaryBits.push(`${needCount} thing${needCount === 1 ? "" : "s"} need${needCount === 1 ? "s" : ""} you below.`);
        else if (calOn || mailOn) summaryBits.push("Nothing else needs you right now.");
        const endTime = (ev) => ev.end && ev.end.dateTime ? new Date(ev.end.dateTime).toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit", timeZone: DEFAULT_TZ }) : "";
        const gapBefore = new Map();
        for (const g of gaps) gapBefore.set(g.to, g.mins);
        const timeline = timed.length ? `<div class="timeline">` + timed.map((ev) => {
          const sh = showingInfo(user, ev);
          const gap = gapBefore.get(new Date(ev.start.dateTime).getTime());
          const gapHtml = gap ? `<div class="gapline">☕ ${esc(briefGapLabel(gap))} before this</div>` : "";
          if (sh) {
            const maps = `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(sh.address)}`;
            return `${gapHtml}<div class="titem showing"><span class="ttime">${esc(fmtTime(ev))}${endTime(ev) ? " to " + esc(endTime(ev)) : ""}</span><br><strong>🏠 Showing: ${esc(sh.address)}</strong>${sh.buyer ? `<br><span class="muted">With: ${esc(sh.buyer)}</span>` : ""}${sh.lock ? `<br>🔑 Access: <strong>${esc(sh.lock)}</strong>` : `<br><span class="muted">No access info on file yet.</span>`}${sh.directions ? `<br><span class="muted">${esc(sh.directions)}</span>` : ""}${sh.notes ? `<br><span class="muted">${esc(sh.notes)}</span>` : ""}<br><a class="btn" href="${maps}" target="_blank" rel="noopener" style="margin-top:8px">Directions</a></div>`;
          }
          return `${gapHtml}<div class="titem"><span class="ttime">${esc(fmtTime(ev))}${endTime(ev) ? " to " + esc(endTime(ev)) : ""}</span><br><strong>${esc(ev.summary || "(no title)")}</strong>${ev.location ? `<br><span class="muted">📍 ${esc(ev.location)}</span>` : ""}</div>`;
        }).join("") + `</div>` : "";
        const listCard = (href, title, sub) => `<a class="note" href="${href}"><span class="ntitle">${esc(title)}</span>${sub ? `<br><span class="muted">${esc(sub)}</span>` : ""}</a>`;
        const needsHtml = [
          ...dueNow.map((f) => listCard("/app/leads", `Follow-up due: ${f.text}`, dueLabel(f))),
          ...newLeadsList.map((c) => listCard("/app/leads", `New lead: ${c.name}`, `${c.source ? sourceInfo(c.source).label : "New lead"}${c.note ? " · " + c.note : ""}`)),
          ...leadSugs.map((sug) => listCard(`/app/notifications#ls-${sug.id}`, `Possible new lead from ${sug.source}`, sug.evidence || sug.subject || "")),
          ...clientFlags.map((chk) => listCard(`/app/notifications#cc-${chk.id}`, chk.title, chk.detail)),
          ...inspSugs.map((sug) => listCard(`/app/notifications#insp-${sug.id}`, `Inspection deadline ${sug.date} found in email`, sug.why || sug.evidence || "")),
          ...pendEmails.map((pe) => listCard(`/app/notifications#pe-${pe.id}`, pe.kind === "welcome" ? `Send the welcome email to ${pe.name}?` : `Ask ${pe.name} for a review?`, pe.why || "")),
          ...candidates.map((c) => listCard(`/app/emails#cand-${c.id}`, `Add to calendar? ${plain(c.title)}`, `${c.label} · from ${senderName(c.from)}`)),
        ].join("");
        let tomorrowHtml = "";
        if (calOn) {
          try {
            const ty = Number(tomorrowKey.slice(0, 4)), tm = Number(tomorrowKey.slice(5, 7));
            const byDayT = await calMonth(store, user, ty, tm);
            const tEv = briefEventsForDay(byDayT[tomorrowKey] || [], tomorrowKey);
            const tEvD = [...dedupeAllDay(tEv.filter((ev) => !(ev.start && ev.start.dateTime))), ...tEv.filter((ev) => ev.start && ev.start.dateTime)];
          if (tEvD.length) tomorrowHtml = `<h2>Tomorrow at a glance · ${esc(tomorrowHead)}</h2>` + tEvD.slice(0, 5).map((ev) => `<div class="card"><strong>${esc(fmtTime(ev))}</strong> ${esc(ev.summary || "(no title)")}${ev.location ? `<br><span class="muted">📍 ${esc(ev.location)}</span>` : ""}</div>`).join("") + (tEvD.length > 5 ? `<p class="muted">Plus ${tEvD.length - 5} more on ${esc(tomorrowHead)}. <a href="/app/calendar">Open Calendar</a></p>` : "");
          } catch {}
        }
        return sendApp(page("Daily Brief", `
        ${head("Daily Brief")}
        <p class="eyebrow">${esc(dateHead)}</p>
        <div class="card briefsum"><strong>${esc(summaryBits.join(" "))}</strong><br><span class="muted">This page is just for today. At midnight it resets and shows the new day.</span></div>
        ${errCard}
        ${calOn ? "" : connectCard(...CONNECT_CAL)}
        ${allDay.length ? `<h2>All day · ${esc(dateHead)}</h2>` + allDay.slice(0, 3).map((ev) => `<div class="card"><strong>📌 ${esc(ev.summary)}</strong>${ev.location ? `<br><span class="muted">📍 ${esc(ev.location)}</span>` : ""}</div>`).join("") + (allDay.length > 3 ? `<p class="muted">+${allDay.length - 3} more all-day. <a href="/app/calendar">Open Calendar</a></p>` : "") : ""}
        <h2>Your day · ${esc(dateHead)}</h2>
        ${timed.length ? timeline : `<p class="muted">${calOn ? "No timed events today. The day is yours." : "No calendar connected yet, so there is no schedule to show."}</p>`}
        ${overlaps.length ? `<div class="card"><strong>⚠️ Overlapping events</strong>${overlaps.map(([a, b]) => `<br><span class="muted">${esc(fmtTime(a))} ${esc(a.summary || "(no title)")} overlaps ${esc(fmtTime(b))} ${esc(b.summary || "(no title)")}</span>`).join("")}</div>` : ""}
        ${dealDue.length ? `<h2>Deal deadlines coming up</h2>` + dealDue.map((x) => listCard("/app/deals", `${x.overdue ? "Overdue: " : ""}${x.label} · ${x.date}`, `${x.deal.property || x.deal.client_name || "Deal"}${x.deal.client_name && x.deal.property ? " · " + x.deal.client_name : ""}`)).join("") : ""}
        <h2>Needs you</h2>
        ${needsHtml || `<p class="muted">Nothing waiting on you. Nice.</p>`}
        <h2>Email to look at</h2>
        ${mailOn ? (needMail.length ? needMail.map((m) => listCard(`/app/emails#mail-${m.id}`, `${senderName(m.from)}`, m.subject)).join("") + `<p><a class="btn" href="/app/flow">Work through unread emails</a></p>` : `<p class="muted">No unread email needs you right now.</p>`) + promoHiddenNote(briefMail.hidden) : connectCard(...CONNECT_MAIL)}
        ${tomorrowHtml}
        <p class="muted">Want the full picture? <a href="/app/calendar">Calendar</a> · <a href="/app/emails">Emails</a> · <a href="/app/leads">Leads</a> · <a href="/app/notifications">Notifications</a></p>
      `));
      }

      if (url.pathname === "/app/notifications") {
        const pendCards = (user.pending_emails || []).map((p) => {
          const c = contactsOf(user).find((x) => x.id === p.contact_id);
          const draft = c ? (p.kind === "welcome" ? welcomeEmail(user, c) : reviewEmail(user, c)) : null;
          return `<div class="card" id="pe-${esc(p.id)}"><strong>${p.kind === "welcome" ? "Welcome email" : "Review ask"}: ${esc(p.name)}</strong><br><span class="muted">${esc(p.why || "")}</span>${draft ? `<br><span class="muted">To: ${esc(c.email || "no email on file")}</span><br><strong>${esc(draft.subject)}</strong><br>${esc(draft.body).replace(/\n/g, "<br>")}` : ""}<br>${c && c.email ? `<form class="inline" method="post" action="/api/pending-email/send"><input type="hidden" name="id" value="${esc(p.id)}"><button class="btn primary" type="submit">Send it</button></form> ` : `<span class="muted">No email on file for them. Add one on the Leads page and this will be ready.</span> `}<form class="inline" method="post" action="/api/pending-email/skip" data-done="Skipped"><input type="hidden" name="id" value="${esc(p.id)}"><button class="btn" type="submit">Skip</button></form></div>`;
        }).join("");
        const inspCards = (user.inspection_suggestions || []).filter((x) => x.status === "pending").map((sug) => {
          const openDeals = dealsOf(user).filter((d) => d.status !== "closed");
          const options = openDeals.map((d) => `<option value="${esc(d.id)}"${sug.deal_id === d.id ? " selected" : ""}>${esc(d.property || d.client_name || "Deal")}${d.client_name && d.property ? " · " + esc(d.client_name) : ""}${d.inspection_date ? ` (now ${esc(d.inspection_date)})` : ""}</option>`).join("");
          return `<div class="card" id="insp-${esc(sug.id)}"><strong>Inspection deadline found: ${esc(sug.date)}</strong><br><span class="muted">${esc(sug.why || "")}</span><br><span class="muted">Evidence: ${esc(sug.evidence || "")}</span><br><span class="muted">From: ${esc(sug.from || "")} · Subject: ${esc(sug.subject || "")}</span>${openDeals.length ? `<form method="post" action="/api/inspection-suggestion/add" data-done="Inspection deadline added to calendar" style="margin-top:8px"><input type="hidden" name="id" value="${esc(sug.id)}"><label class="flabel">Which deal is this for?</label><select name="deal_id">${options}</select><button class="btn primary" type="submit" style="margin-top:8px">Add deadline and calendar event</button></form>` : `<p class="muted">Add the deal first, then come back here.</p><a class="btn primary" href="/app/deals?add=1">Add a deal</a>`}<form class="ifl" method="post" action="/api/inspection-suggestion/dismiss" data-done="Dismissed"><input type="hidden" name="id" value="${esc(sug.id)}"><button class="btn" type="submit">Not a deadline</button></form></div>`;
        }).join("");
        const sugCards = (user.lead_suggestions || []).filter((x) => x.status === "pending").map((sug) => `<div class="card" id="ls-${esc(sug.id)}"><strong>Possible new lead from ${esc(sug.source)}</strong><br><span class="muted">The alert did not have enough to add them on its own, so nothing was created. Here is what it said: ${esc(sug.evidence || "")}</span><br><span class="muted">Subject: ${esc(sug.subject || "")}</span><form method="post" action="/api/lead-suggestion/add" data-done="Lead added" style="margin-top:8px"><input type="hidden" name="id" value="${esc(sug.id)}"><input type="text" name="name" value="${esc(sug.name || "")}" placeholder="Their name"><button class="btn primary" type="submit">Add as lead</button></form><form class="ifl" method="post" action="/api/lead-suggestion/dismiss" data-done="Dismissed"><input type="hidden" name="id" value="${esc(sug.id)}"><button class="btn" type="submit">Not a lead</button></form></div>`).join("");
        const clientCards = (user.client_checks || []).filter((x) => x.status === "pending").map((chk) => {
          const c = contactsOf(user).find((x) => x.id === chk.contact_id);
          const leadHref = c ? `/app/leads${c.stage === "purchased" ? "?view=past" : ""}#lead-${esc(c.id)}` : "/app/leads";
          return `<div class="card" id="cc-${esc(chk.id)}"><strong>${esc(chk.title)}</strong><br><span class="muted">${esc(chk.detail)}</span><br><span class="muted">${esc(chk.evidence || "")}</span><br>${chk.fix ? `<form class="inline" method="post" action="/api/client-check/fix" style="margin-top:8px"><input type="hidden" name="id" value="${esc(chk.id)}"><button class="btn primary" type="submit">${esc(chk.fix_label || "Fix it")}</button></form> ` : ""}<form class="inline" method="post" action="/api/client-check/keep"><input type="hidden" name="id" value="${esc(chk.id)}"><button class="btn" type="submit">Keep it</button></form> <a class="btn" href="${leadHref}">Open lead</a></div>`;
        }).join("");
        const restNotes = notes.filter((n) => n.kind !== "pending_email" && !/^\/app\/notifications#(cc|ls|insp)-/.test(String(n.href || "")));
        return sendApp(page("Notifications", `
        ${head("Notifications")}
        ${errCard}
        <p class="muted">Clearing the bell only hides alerts. Anything actionable stays here until you handle it.</p>
        <p class="muted">Once a day the app cross-checks your clients' info and flags anything that looks mixed up here. It never changes a client's info on its own. You approve every fix.</p>
        ${clientCards}
        ${pendCards}
        ${inspCards}
        ${sugCards}
        ${restNotes.length ? restNotes.map((n) => n.kind === "email" && n.view ? `<div class="note"><a href="${n.href}" style="text-decoration:none;color:inherit"><span class="ntitle">${esc(n.title)}</span><br><span class="muted">${esc(n.sub)}</span></a><br><a class="btn" href="${n.view}" target="_blank" rel="noopener" style="margin-top:8px">View</a></div>` : `<a class="note" href="${n.href}"><span class="ntitle">${esc(n.title)}</span><br><span class="muted">${esc(n.sub)}</span></a>`).join("") : (clientCards || pendCards || inspCards || sugCards) ? "" : `<p class="muted">Nothing needs you right now.</p>`}
      `));
      }

      if (url.pathname === "/app/emails") {
        const skipSet = snoozeIdSet(user);
        const doneSet = new Set(user.flow_done || []);
        const pageMail = filterPromoMail(user, emails); const activeMail = pageMail.visible.filter((m) => m.unread && !doneSet.has(m.id) && !skipSet.has(m.id));
        const skippedMail = pageMail.visible.filter((m) => m.unread && !doneSet.has(m.id) && skipSet.has(m.id));
        return sendApp(page("Emails", `
        ${head("Emails")}
        ${serviceConnected(user, "mail") ? "" : connectCard(...CONNECT_MAIL)}
        ${errCard}
        <p><a class="btn primary" href="/app/flow" style="display:block;text-align:center;text-decoration:none">Work through unread emails, one at a time</a></p>
        ${candidates.length ? `<h2>Needs your answer</h2>
        <p class="muted">Found in your email and not on your calendar. These stay here until you answer each one.</p>
        ${candidates.map((c) => { const ci = mailIntel({ subject: c.title, from: c.from, snippet: c.snippet || "" }, c); return `<div class="card" id="cand-${esc(c.id)}"><strong>${esc(plain(c.title))}</strong><br><span class="muted">${esc(c.label)} · from ${esc(senderName(c.from))}</span>${mailIntelHtml(ci)}<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px"><form method="post" action="/api/calendar/add" data-done="Added to your calendar" style="margin:0"><input type="hidden" name="cid" value="${esc(c.id)}"><input type="hidden" name="title" value="${esc(c.title)}"><input type="hidden" name="date" value="${esc(c.date)}"><input type="hidden" name="time" value="${esc(c.time)}"><button class="btn primary" type="submit">Add to calendar</button></form><form method="post" action="/api/calendar/dismiss" data-done="Dismissed" style="margin:0"><input type="hidden" name="cid" value="${esc(c.id)}"><button class="btn" type="submit">No, not an event</button></form></div></div>`; }).join("")}` : `<p class="muted">Nothing waiting on your answer.</p>`}
        <h2>Your unread email, explained</h2><p class="muted">Each card says what the email is, what it wants, and any date, address, or deadline found in it. Scheduling emails get an Add to calendar button.</p>
        <p class="muted">Unread only. Skip shelves an email for 12 hours, then it comes back if it is still unread. Mark as read, or sending a reply, takes it off this list for good.</p>${promoHiddenNote(pageMail.hidden)}
        ${!user.ai_key ? `<div class="card"><strong>Connect Claude to get suggested replies and email summaries.</strong><br><span class="muted">Connect your Claude account with an API key and both switch on.</span><br>${connectButtons("ai")}</div>` : ""}
        ${activeMail.length ? activeMail.map((m) => {
          const s = (user.suggestions || {})[m.id];
          const suggestUi = user.ai_key
            ? `<form class="inline" method="post" action="/api/ai/suggest"><input type="hidden" name="mid" value="${esc(m.id)}"><button class="btn" type="submit">Suggest a reply</button></form>`
            : "";
          const card = !s ? "" : s.error
            ? `<div class="card"><strong>Suggested reply did not work.</strong><br><span class="muted">${esc(s.error)}</span></div>`
            : `<div class="card">${s.action ? `<strong>Suggested move:</strong> ${esc(s.action)}<br>` : ""}${s.send_failed ? `<p><strong>That reply did not send.</strong> <span class="muted">Your words are saved here. Try again.</span></p>` : ""}<form method="post" action="/api/ai/send"><input type="hidden" name="mid" value="${esc(m.id)}"><textarea name="body" rows="7">${esc(s.draft)}</textarea><button class="btn primary" type="submit">Send reply</button></form><form class="inline" method="post" action="/api/ai/dismiss" data-done="Draft dismissed"><input type="hidden" name="mid" value="${esc(m.id)}"><button class="btn" type="submit">Dismiss</button></form></div>`;
          const rd = sendDraft(user, `reply:${m.id}`);
          const replyUi = `<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px"><button class="btn" type="button" data-replybtn="replybox-${esc(m.id)}">Reply</button><form method="post" action="/api/emails/skip" data-done="Skipped for now" style="margin:0"><input type="hidden" name="mid" value="${esc(m.id)}"><button class="btn" type="submit">Skip</button></form><form method="post" action="/api/emails/read" data-done="Marked as read" data-readform="mail-${esc(m.id)}" style="margin:0"><input type="hidden" name="mid" value="${esc(m.id)}"><button class="btn" type="submit">Mark as read</button></form></div><div id="replybox-${esc(m.id)}" style="display:${rd ? "block" : "none"}">${rd ? `<p><strong>That reply did not send.</strong> <span class="muted">Your words are saved here. Try again.</span></p>` : ""}<form method="post" action="/api/emails/reply"><input type="hidden" name="mid" value="${esc(m.id)}"><textarea name="body" rows="4" id="reply-${esc(m.id)}" placeholder="Type a reply, or tap Speak and talk">${rd ? esc(rd.body) : ""}</textarea><button class="btn" type="button" data-mic="reply-${esc(m.id)}">🎤 Speak</button> <button class="btn primary" type="submit">Send reply</button></form></div>`;
          const candFor = candidates.find((c) => c.id === m.id);
          const aiSum = (user.summaries || {})[m.id];
          const intel = mailIntel(aiSum ? { ...m, snippet: aiSum } : m, candFor);
          const calBtn = intel.scheduling && intel.date && !candFor ? `<form method="post" action="/api/calendar/add" data-done="Added to your calendar" style="margin:0"><input type="hidden" name="cid" value="${esc(m.id)}"><input type="hidden" name="title" value="${esc(plain(m.subject))}"><input type="hidden" name="date" value="${esc(intel.date)}"><input type="hidden" name="time" value="${esc(intel.time)}"><button class="btn primary" type="submit">Add to calendar${intel.whenLabel ? ` (${esc(intel.whenLabel)})` : ""}</button></form>` : "";
          return `<div class="card" id="mail-${esc(m.id)}"><strong>${m.unread ? "New · " : ""}${esc(m.subject)}</strong><br><span class="muted">From ${esc(senderName(m.from))}${fmtMailDate(m.date) ? ` · ${esc(fmtMailDate(m.date))}` : ""}</span>${mailIntelHtml(intel)}${calBtn ? `<div style="margin-top:8px">${calBtn}</div>` : ""}${suggestUi ? `<br>${suggestUi}` : ""}${card}${replyUi}</div>`;
        }).join("") : `<p class="muted">${skippedMail.length ? "Everything unread is skipped for now. Skipped emails come back on their own after 12 hours." : "No unread email waiting. Once you read or reply to an email here, it leaves this list for good."}</p>`}
        ${skippedMail.length ? `<h3>Skipped for now (${skippedMail.length})</h3><p class="muted">These come back on their own after 12 hours, or bring one back now.</p>${skippedMail.map((m) => `<div class="card" id="mail-${esc(m.id)}"><strong>${esc(m.subject)}</strong><br><span class="muted">${esc(senderName(m.from))}</span><br><form class="inline" method="post" action="/api/emails/unskip" data-done="Brought back"><input type="hidden" name="mid" value="${esc(m.id)}"><button class="btn" type="submit">Unskip</button></form></div>`).join("")}` : ""}
        <script>
        document.querySelectorAll("[data-readform]").forEach(function (f) { f.addEventListener("submit", function () { var card = document.getElementById(f.getAttribute("data-readform")); if (card) card.style.display = "none"; }); });
        (function () { if (location.hash.length > 1) { var el = document.getElementById(location.hash.slice(1)); if (el) setTimeout(function () { el.scrollIntoView({ block: "start" }); el.style.outline = "3px solid #b08d4f"; el.style.outlineOffset = "2px"; }, 60); } })();
        document.querySelectorAll("[data-replybtn]").forEach(function (b) { b.addEventListener("click", function () { var box = document.getElementById(b.getAttribute("data-replybtn")); if (!box) return; box.style.display = box.style.display === "none" ? "block" : "none"; if (box.style.display === "block") { var ta = box.querySelector("textarea"); if (ta) ta.focus(); } }); });

        </script>
      `));
      }

      if (url.pathname === "/app/calendar") {
        const tzFmt = new Intl.DateTimeFormat("en-CA", { timeZone: DEFAULT_TZ, year: "numeric", month: "2-digit", day: "2-digit" });
        const todayKey = tzFmt.format(new Date());
        const mParam = (url.searchParams.get("m") || "").match(/^(\d{4})-(\d{2})$/);
        const cy = mParam ? Number(mParam[1]) : Number(todayKey.slice(0, 4));
        const cm = mParam ? Number(mParam[2]) : Number(todayKey.slice(5, 7));
        const selDay = /^(\d{4})-(\d{2})-(\d{2})$/.test(url.searchParams.get("d") || "") ? url.searchParams.get("d") : todayKey;
        let byDay = {}, calError = "";
        try { byDay = await calMonth(store, user, cy, cm); } catch (e) { calError = /quota|rate_limit|rate limit|429/i.test(String(e.message || e)) ? "Your calendar is asking the app to slow down, so the month view could not load. Try again in a minute." : "The month view could not load."; }
        const monthName = new Date(Date.UTC(cy, cm - 1, 1)).toLocaleDateString("en-US", { month: "long", year: "numeric", timeZone: "UTC" });
        const pmD = new Date(Date.UTC(cy, cm - 2, 1)); const nmD = new Date(Date.UTC(cy, cm, 1));
        const pKey = `${pmD.getUTCFullYear()}-${String(pmD.getUTCMonth() + 1).padStart(2, "0")}`;
        const nKey = `${nmD.getUTCFullYear()}-${String(nmD.getUTCMonth() + 1).padStart(2, "0")}`;
        const firstDow = new Date(Date.UTC(cy, cm - 1, 1)).getUTCDay();
        const daysInMonth = new Date(Date.UTC(cy, cm, 0)).getUTCDate();
        let cells = "";
        for (let i = 0; i < firstDow; i++) cells += `<span class="calcell empty"></span>`;
        for (let d = 1; d <= daysInMonth; d++) {
          const key = `${cy}-${String(cm).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
          const n = (byDay[key] || []).length;
          cells += `<a class="calcell${key === todayKey ? " today" : ""}${key === selDay ? " sel" : ""}" href="/app/calendar?m=${cy}-${String(cm).padStart(2, "0")}&d=${key}">${d}${n ? `<span class="caln">${n}</span>` : ""}</a>`;
        }
        const dayEvents = byDay[selDay] || [];
        const selLabel = new Date(selDay + "T12:00:00Z").toLocaleDateString("en-US", { weekday: "long", month: "long", day: "numeric", timeZone: "UTC" });
        return sendApp(page("Calendar", `
        ${head("Calendar")}
        ${serviceConnected(user, "calendar") ? "" : connectCard(...CONNECT_CAL)}
        ${errCard}
        <h2>Calendar today · ${esc(new Date(todayKey + "T12:00:00Z").toLocaleDateString("en-US", { weekday: "long", month: "short", day: "numeric", timeZone: "UTC" }))}</h2>
        ${events.length ? `<ul>${events.map((ev) => `<li><strong>${esc(fmtTime(ev))}</strong> ${esc(ev.summary || "(no title)")}${ev.location ? ` <span class="muted">${esc(ev.location)}</span>` : ""}</li>`).join("")}</ul>` : `<p class="muted">Nothing on the calendar today.</p>`}
        <h2>Full calendar</h2>
        <p><a class="btn" href="https://calendar.google.com/calendar/r" target="_blank" rel="noopener">Open in Google Calendar</a></p>
        <div class="row"><a class="back" href="/app/calendar?m=${pKey}">&larr; Prev</a><strong>${esc(monthName)}</strong><a class="back" href="/app/calendar?m=${nKey}">Next &rarr;</a></div>
        <div class="calgrid"><span class="caldow">Su</span><span class="caldow">Mo</span><span class="caldow">Tu</span><span class="caldow">We</span><span class="caldow">Th</span><span class="caldow">Fr</span><span class="caldow">Sa</span>${cells}</div>
        ${calError ? `<div class="card"><span class="muted">${esc(calError)}</span></div>` : `<h3>${esc(selLabel)}</h3>${dayEvents.length ? `<ul>${dayEvents.map((ev) => `<li><strong>${esc(fmtTime(ev))}</strong> ${esc(ev.summary || "(no title)")}${ev.location ? ` <span class="muted">${esc(ev.location)}</span>` : ""}</li>`).join("")}</ul>` : `<p class="muted">Nothing that day.</p>`}`}
        ${autoAdded.length ? `<h2>Added for you</h2>
        ${autoAdded.map((c) => `<div class="card"><strong>${esc(plain(c.title))}</strong><br><span class="muted">${esc(c.label)} · ${esc(c.note || "Added to your calendar.")}</span></div>`).join("")}` : ""}
        <h2>Add an event</h2>
        ${serviceConnected(user, "calendar") ? "" : `<p class="muted">Adding events needs a connected calendar. Connect Google or Microsoft first, then add it here.</p>${connectButtons("calendar")}`}
        <form method="post" action="/api/calendar/manual-add" data-done="Event added">
          <input type="text" name="title" id="cal-title" placeholder="Event title, type it or tap Speak" required>
          <button class="btn" type="button" data-mic="cal-title">🎤 Speak</button>
          <span class="muted">Day</span>
          <input type="date" name="date" value="${esc(selDay)}" required>
          <span class="muted">Starts</span>
          <input type="time" name="time">
          <span class="muted">Ends (optional, defaults to one hour)</span>
          <input type="time" name="end_time">
          <button class="btn primary" type="submit">Add to calendar</button>
        </form>
        <script>

        </script>
      `));
      }

      if (url.pathname === "/app/leads") {
        const view = url.searchParams.get("view") === "past" ? "past" : "leads";
        const tab = ["today","all","quiet","add"].includes(url.searchParams.get("tab")) ? url.searchParams.get("tab") : "today";
        const allContacts = contactsOf(user);
        const newContacts = allContacts.filter((c) => c.is_new && c.stage !== "purchased");
        const activeContacts = allContacts.filter((c) => c.stage !== "purchased" && !c.is_new).sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
        const pastContacts = allContacts.filter((c) => c.stage === "purchased").sort((a, b) => new Date(b.purchased_at || b.created_at) - new Date(a.purchased_at || a.created_at));
        const contactName = (id) => { const c = allContacts.find((x) => x.id === id); return c ? c.name : ""; };
        const gapDays = autoCheckinGap(user);
        const dueFus = openSorted.filter((f) => f.due && new Date(f.due).getTime() <= nowMs + 86400000);
        const dueIds = new Set(dueFus.map((f) => f.contact_id).filter(Boolean));
        const todayContacts = allContacts.filter((c) => c.stage !== "purchased" && (dueIds.has(c.id) || c.is_new || c.replied_at));
        const quietContacts = allContacts.filter((c) => c.stage !== "purchased" && !c.is_new && !dueIds.has(c.id) && (nowMs - leadLastContactMs(c)) >= gapDays * 86400000).sort((a,b) => leadLastContactMs(a) - leadLastContactMs(b));
        const daysQuiet = (c) => Math.max(0, Math.floor((nowMs - leadLastContactMs(c)) / 86400000));
        const lastContactLabel = (c) => { const d = daysQuiet(c); return d === 0 ? "Last contact today" : d === 1 ? "Last contact yesterday" : "Last contact " + d + " days ago"; };
        const remindForm = (c) => `<details><summary>Remind me</summary><div class="acts">${[[1,"Tomorrow"],[3,"3 days"],[7,"1 week"],[30,"1 month"]].map(([d,l]) => `<form class="ifl" method="post" action="/api/contacts/remind" data-done="Reminder set"><input type="hidden" name="id" value="${c.id}"><input type="hidden" name="days" value="${d}"><button class="btn" type="submit">${l}</button></form>`).join("")}</div><form method="post" action="/api/contacts/remind" data-done="Reminder set"><input type="hidden" name="id" value="${c.id}"><span class="muted">Pick date</span><input type="date" name="date" required><button class="btn primary" type="submit">Set reminder</button></form></details>`;
        const timelineHtml = (c) => {
          const items = [...(c.timeline || [])];
          if (!items.length && c.created_at) items.push({ at: c.created_at, kind: "lead", text: "Lead added" });
          if (c.contacted_at && !items.some((t) => ["call","email","checkin","intro"].includes(t.kind))) items.push({ at: c.contacted_at, kind: "call", text: "Contacted" });
          items.sort((a,b) => new Date(b.at) - new Date(a.at));
          return `<details><summary>Notes and history (${items.length})</summary><div style="border-left:3px solid #ddd2bd;margin:10px 0 10px 4px;padding-left:12px">${items.map((t) => `<div style="margin-bottom:8px"><span class="muted">${esc(new Date(t.at).toLocaleDateString("en-US", { timeZone: DEFAULT_TZ, month: "short", day: "numeric" }))}</span> ${esc(t.text)}</div>`).join("") || `<span class="muted">Nothing yet. Add a note below.</span>`}</div><form method="post" action="/api/contacts/note" data-done="Note saved"><input type="hidden" name="id" value="${c.id}"><textarea name="text" rows="3" placeholder="Add a note, where things stand"></textarea><button class="btn primary" type="submit">Add note</button></form></details>`;
        };
        const stageOptions = (c) => Object.keys(STAGE_LABELS).map((s) => `<option value="${s}"${c.stage === s ? " selected" : ""}>${STAGE_LABELS[s]}</option>`).join("");
        const contactCard = (c) => `<div class="card ccard" id="lead-${esc(c.id)}" data-q="${esc((c.name + " " + c.phone + " " + c.email + " " + c.source + " " + c.note).toLowerCase())}">
          <strong>${esc(c.name)}</strong> <span class="muted">${stageLabel(c.stage)}</span>${c.replied_at ? ` <span class="badge" style="position:static;display:inline-flex">Replied</span>` : dueIds.has(c.id) ? ` <span class="badge" style="position:static;display:inline-flex;background:#17202b">Due today</span>` : c.is_new ? ` <span class="badge" style="position:static;display:inline-flex">New</span>` : daysQuiet(c) >= gapDays && c.stage !== "purchased" ? ` <span class="muted">${daysQuiet(c)} days quiet</span>` : ""}
          <br><span class="muted">${esc(lastContactLabel(c))}${c.source ? " · From " + esc(sourceInfo(c.source).label) : ""}</span>
          ${c.stage_why ? `<br><span class="muted">${esc(c.stage_why)}</span>` : ""}
          ${c.source ? `<br><span class="muted">From ${esc(sourceInfo(c.source).label)}</span>` : ""}
          ${c.note ? `<br>${esc(c.note)}` : ""}
          ${c.phone || c.email ? `<br>${c.phone ? `<a href="tel:${esc(c.phone)}">${esc(c.phone)}</a>` : ""}${c.phone && c.email ? " · " : ""}${c.email ? `<a href="mailto:${esc(c.email)}">${esc(c.email)}</a>` : ""}` : ""}
          ${c.stage === "purchased" && c.purchased_at ? `<br><span class="muted">Purchased ${esc(new Date(c.purchased_at).toLocaleDateString("en-US", { timeZone: DEFAULT_TZ }))}</span>` : ""}
          <div class="acts">
            ${c.phone ? `<a class="btn primary" href="tel:${esc(c.phone)}">Call</a><a class="btn" href="${esc(whatsappLink(c.phone))}" target="_blank" rel="noopener">Text</a>` : ""}
            ${c.email ? `<a class="btn" href="mailto:${esc(c.email)}">Email</a>` : ""}
          </div>
          ${remindForm(c)}
          ${timelineHtml(c)}
          <div class="acts">
            ${c.phone ? `<a class="btn" href="${esc(whatsappLink(c.phone))}" target="_blank" rel="noopener">WhatsApp</a>${smsLink(c.phone) ? ` <a class="btn" href="${esc(smsLink(c.phone))}">Text app</a>` : ""}` : ""}
            <span data-folderwrap="${c.id}">${c.folder_url ? `<a class="btn" href="${esc(acctLink(c.folder_url, user))}" target="_blank" rel="noopener">📁 Folder</a> <label class="btn">Add file<input type="file" data-fileinput="${c.id}" style="display:none"></label>` : `<form class="ifl" method="post" action="/api/contacts/folder" data-folderform="1"><input type="hidden" name="id" value="${c.id}"><button class="btn" type="submit">Create folder</button></form>`}</span>
            ${c.is_new ? `<form class="ifl" method="post" action="/api/contacts/contacted" data-done="Marked contacted"><input type="hidden" name="id" value="${c.id}"><button class="btn" type="submit">Mark contacted</button></form>` : ""}
            ${c.is_new ? `<form class="ifl" method="post" action="/api/contacts/dismiss" data-done="Dismissed"><input type="hidden" name="id" value="${c.id}"><button class="btn" type="submit">Dismiss</button></form>` : ""}
          </div>
          ${c.email ? (() => { const d = sendDraft(user, `email:${c.id}`); return `<details${d ? " open" : ""}><summary>Email</summary>${d ? `<p><strong>That email did not send.</strong> <span class="muted">Your words are saved here. Try again.</span></p>` : ""}<form method="post" action="/api/contacts/email"><input type="hidden" name="id" value="${c.id}"><input type="hidden" name="kind" value="email"><input type="text" name="subject" placeholder="Subject" value="${d ? esc(d.subject) : ""}"><textarea name="body" rows="5" id="email-${c.id}" placeholder="Write your email">${d ? esc(d.body) : ""}</textarea><button class="btn" type="button" data-mic="email-${c.id}">🎤 Speak</button> <button class="btn primary" type="submit">Send email</button></form></details>`; })() : ""}
          ${c.email ? (() => { const ck = defaultCheckin(user, c); const d = sendDraft(user, `checkin:${c.id}`); return `<details${d ? " open" : ""}><summary>Check in by email</summary>${d ? `<p><strong>That check-in did not send.</strong> <span class="muted">Your words are saved here. Try again.</span></p>` : ""}<form method="post" action="/api/contacts/email"><input type="hidden" name="id" value="${c.id}"><input type="hidden" name="kind" value="checkin"><input type="text" name="subject" value="${esc(d && d.subject ? d.subject : ck.subject)}"><textarea name="body" rows="7" id="checkin-${c.id}">${esc(d ? d.body : ck.body)}</textarea><button class="btn" type="button" data-mic="checkin-${c.id}">🎤 Speak</button> <button class="btn primary" type="submit">Send check-in email</button></form></details>`; })() : ""}
          ${c.is_new && c.email ? (() => { const d = sendDraft(user, `intro:${c.id}`); return `<details${d ? " open" : ""}><summary>Send the intro email</summary>${d ? `<p><strong>That intro email did not send.</strong> <span class="muted">Your words are saved here. Try again.</span></p>` : ""}<form method="post" action="/api/contacts/intro"><input type="hidden" name="id" value="${c.id}"><textarea name="body" rows="6">${esc(d ? d.body : defaultIntro(user, c))}</textarea><button class="btn primary" type="submit">Send intro email</button></form></details>`; })() : ""}
          ${c.phone ? (() => { const msg = textBody(defaultCheckin(user, c).body); const digits = phoneDigits(c.phone); return `<details><summary>Check in by text</summary><textarea rows="6" id="checkin-text-${c.id}">${esc(msg)}</textarea><a class="btn primary" href="${esc(whatsappTextLink(c.phone, msg))}" target="_blank" rel="noopener" data-wa-for="checkin-text-${c.id}" data-wa-base="${digits ? `https://wa.me/${digits}` : "https://web.whatsapp.com/"}">Open in WhatsApp</a> <span class="muted">${digits ? "Review it in WhatsApp and send it there. First time, WhatsApp will ask you to sign in." : "That phone number looks incomplete, so this opens WhatsApp home. Copy the words above, or fix the number under Edit."}</span></details>`; })() : ""}
          ${c.is_new && c.phone ? (() => { const msg = textBody(defaultIntro(user, c)); const digits = phoneDigits(c.phone); return `<details><summary>Send the intro by text</summary><textarea rows="5" id="intro-text-${c.id}">${esc(msg)}</textarea><a class="btn primary" href="${esc(whatsappTextLink(c.phone, msg))}" target="_blank" rel="noopener" data-wa-for="intro-text-${c.id}" data-wa-base="${digits ? `https://wa.me/${digits}` : "https://web.whatsapp.com/"}">Open in WhatsApp</a> <span class="muted">${digits ? "Review it in WhatsApp and send it there, then tap Mark contacted. First time, WhatsApp will ask you to sign in." : "That phone number looks incomplete, so this opens WhatsApp home. Copy the words above, or fix the number under Edit."}</span></details>`; })() : ""}
          ${c.is_new && !c.email && c.phone ? `<p class="muted">No email on file, so the intro goes by text instead.</p>` : ""}
          ${c.is_new && !c.email && !c.phone ? `<p class="muted">No email or phone on file yet. Add one under Edit, then send the intro.</p>` : ""}
          <details><summary>Edit</summary><form method="post" action="/api/contacts/edit" data-done="Lead saved"><input type="hidden" name="id" value="${c.id}"><input type="text" name="name" value="${esc(c.name)}"><input type="tel" name="phone" value="${esc(c.phone)}" placeholder="Phone"><input type="email" name="email" value="${esc(c.email)}" placeholder="Email"><select name="source">${sourceOptions(c.source)}</select><input type="text" name="note" value="${esc(c.note)}" placeholder="What they asked about"><button class="btn primary" type="submit">Save changes</button></form></details>
          <div class="acts">
            <form class="ifl" method="post" action="/api/contacts/stage" data-done="Stage saved"><input type="hidden" name="id" value="${c.id}"><select name="stage">${stageOptions(c)}</select> <button class="btn" type="submit">Set stage</button></form>
            <form class="ifl" method="post" action="/api/contacts/auto" data-done="Auto emails updated"><input type="hidden" name="id" value="${c.id}"><button class="btn" type="submit">Auto emails: ${c.auto_emails === false ? "Off" : "On"}</button></form>
            ${c.stage !== "purchased" ? `<form class="ifl" method="post" action="/api/contacts/cold" data-done="Marked cold"><input type="hidden" name="id" value="${c.id}"><button class="btn" type="submit">Mark cold</button></form>` : ""}
            <form class="ifl" method="post" action="/api/contacts/delete" data-confirm2="1" data-done="Lead deleted"><input type="hidden" name="id" value="${c.id}"><button class="btn" type="submit">Delete</button></form>
          </div>
        </div>`;
        const addLeadHtml = `        <details class="card"><summary class="btn primary" style="cursor:pointer; display:block; text-align:center">＋ Add a lead</summary>
        <form method="post" action="/api/contacts/add" data-done="Lead added" style="margin-top:12px">
          <input type="text" name="name" placeholder="Name" required>
          <input type="tel" name="phone" placeholder="Phone (optional)">
          <input type="email" name="email" placeholder="Email (optional)">
          <select name="source"><option value="">Where they came from</option>${sourceOptions("")}</select>
          <input type="text" name="note" placeholder="What they asked about, e.g. 123 Main St (optional)">
          <button class="btn primary" type="submit">Add lead</button>
        </form></details>
        <details><summary>Import contacts from a file (CSV or vCard)</summary>
          <p class="muted">Pick an export file and its contents fill the box, or paste the contents in. This is also how a FollowUpBoss export comes in. Duplicates by email or phone are skipped.</p>
          <form method="post" action="/api/contacts/import" data-done="Import finished">
            <input type="file" id="imp-file" accept=".csv,.vcf,.txt">
            <textarea name="text" id="imp-text" rows="6" placeholder="File contents appear here"></textarea>
            <button class="btn primary" type="submit">Import</button>
          </form>
        </details>
`;
        return sendApp(page("Leads", `
        ${head("Leads")}
        <h2 style="margin-top:4px">Who needs you today</h2><p class="muted">Reminders first, then tracking and notes on where things stand.</p>
        ${serviceConnected(user, "mail") ? "" : connectCard("Connect Gmail or Outlook to catch new leads automatically.", "Connect Gmail or Outlook on Connections and Zillow, Realtor.com, and FollowUpBoss lead alerts land here on their own, and intro and check-in emails send from the app. You can still add leads by hand below, and texting works either way.", "mail")}
        ${serviceConnected(user, "files") ? "" : connectCard("Connect Google Drive to organize all of your clients' files.", "Connect Google Drive or OneDrive on Connections and each lead gets their own folder there. Everything else on this page works without it.", "files")}
        <div class="card"><strong>Sign into WhatsApp to text your clients.</strong><br><span class="muted">Texting opens WhatsApp in a new tab. Sign in the first time, then your check-ins and intros open ready to send.</span><br>${connectButtons("whatsapp")}</div>
        <input type="search" id="lead-search" placeholder="Search leads">
        <div class="acts" style="margin:12px 0">
          <a class="btn${tab === "today" && view !== "past" ? " primary" : ""}" href="/app/leads?tab=today">Today (${todayContacts.length})</a>
          <a class="btn${tab === "all" && view !== "past" ? " primary" : ""}" href="/app/leads?tab=all">All leads</a>
          <a class="btn${tab === "quiet" && view !== "past" ? " primary" : ""}" href="/app/leads?tab=quiet">Quiet (${quietContacts.length})</a>
          <a class="btn${tab === "add" && view !== "past" ? " primary" : ""}" href="/app/leads?tab=add">+ Add</a>
          <a class="btn${view === "past" ? " primary" : ""}" href="/app/leads?view=past">Past clients</a>
        </div>
        ${view === "past" ? `
        <h2>Past clients (${pastContacts.length})</h2>
        ${pastContacts.length ? pastContacts.map(contactCard).join("") : `<p class="muted">Nobody here yet. When a lead buys, set their stage to Past client and they move here.</p>`}
        ` : tab === "add" ? `
        <h2>Add a lead</h2>
        ${addLeadHtml}
        ` : tab === "quiet" ? `
        <h2>Going quiet (${quietContacts.length})</h2>
        <p class="muted">No contact in ${gapDays} days or more. Send a check-in, set a reminder, or mark them cold.</p>
        ${quietContacts.length ? quietContacts.map(contactCard).join("") : `<p class="muted">Nobody is going quiet. Nice work staying in touch.</p>`}
        ` : tab === "all" ? `
        ${newContacts.length ? `<h2>New leads (${newContacts.length})</h2>${newContacts.map(contactCard).join("")}` : ""}
        ${addLeadHtml}
        <h2>All leads (${newContacts.length + activeContacts.length})</h2>
        ${activeContacts.length ? activeContacts.map(contactCard).join("") : (newContacts.length ? "" : `<p class="muted">No leads yet. Tap + Add, import a list, or connect your email so lead alerts land here on their own.</p>`)}
        ` : `
        <h2>Reminders due today (${todayContacts.length})</h2>
        ${todayContacts.length ? todayContacts.map(contactCard).join("") : `<div class="card"><strong>Nobody needs you right now.</strong><br><span class="muted">${allContacts.some((c) => c.stage !== "purchased") ? "Set a reminder on any lead and they will show up here when it is time. Quiet leads are below." : "Add your first lead with + Add, or connect Gmail or Outlook so lead alerts land here automatically."}</span></div>`}
        <h2>Going quiet (${quietContacts.length})</h2>
        ${quietContacts.length ? quietContacts.slice(0, 5).map(contactCard).join("") + (quietContacts.length > 5 ? `<p><a class="btn" href="/app/leads?tab=quiet">See all ${quietContacts.length} quiet leads</a></p>` : "") : `<p class="muted">Nobody is going quiet.</p>`}
        <details class="card"><summary><strong>Automated emails and reminders</strong></summary>
          <p class="muted">New leads get an intro draft ready to send. Quiet leads surface here with a check-in draft. Nothing sends on its own unless you turn it on, and every email sent is logged on the lead's history. If a lead replies, they jump to Today.</p>
          <form method="post" action="/api/leads/prefs" data-done="Lead settings saved">
            <label><input type="checkbox" name="auto_checkin_suggest"${user.prefs && user.prefs.auto_checkin_suggest ? " checked" : ""}> Suggest a check-in when a lead goes quiet</label><br>
            <span class="muted">Quiet after</span> <input type="number" name="auto_checkin_days" min="3" max="90" value="${gapDays}" style="width:80px"> <span class="muted">days with no contact</span><br>
            <label><input type="checkbox" name="followups_to_calendar"${user.prefs && user.prefs.followups_to_calendar ? " checked" : ""}> Add follow-ups to my calendar</label><br>
            <button class="btn primary" type="submit">Save lead settings</button>
          </form>
        </details>
        `}
        <details class="card"><summary class="btn" style="cursor:pointer; display:block; text-align:center">🔔 Follow-ups (${open.length} open)</summary>
        <div style="margin-top:10px">
        ${openSorted.map((f) => {
          const overdue = f.due && new Date(f.due).getTime() <= nowMs;
          return `<div class="card"><form method="post" action="/api/followups/toggle" data-done="Follow-up updated"><input type="hidden" name="id" value="${f.id}"><label><input type="checkbox" onchange="this.form.submit()"> ${esc(f.text)}</label></form>${f.contact_id && contactName(f.contact_id) ? `<span class="muted">For ${esc(contactName(f.contact_id))}</span><br>` : ""}${f.due ? `<span class="muted">${overdue ? "<strong>Due now:</strong> " : "Due "}${esc(dueLabel(f))}</span>` : ""}${f.note ? `<br><span class="muted">${esc(f.note)}</span>` : ""}</div>`;
        }).join("")}
        ${done.map((f) => `<form method="post" action="/api/followups/toggle" data-done="Follow-up updated"><input type="hidden" name="id" value="${f.id}"><label class="done"><input type="checkbox" checked onchange="this.form.submit()"> ${esc(f.text)}</label></form>`).join("")}
        </div>
        <h3>Add a follow-up</h3>
        <form method="post" action="/api/followups" data-done="Follow-up added">
          <span class="muted">Pick a lead</span>
          <select name="contact_id" required><option value="">Choose a lead</option>${allContacts.filter((c) => c.stage !== "purchased").map((c) => `<option value="${c.id}">${esc(c.name)}</option>`).join("")}</select>
          <input type="text" name="text" id="fu-text" placeholder="What to do, e.g. Call about the listing" required>
          <button class="btn" type="button" data-mic="fu-text">🎤 Speak</button>
          <span class="muted">When (optional)</span>
          <input type="datetime-local" name="due">
          <input type="text" name="note" placeholder="Brief note (optional)">
          <button class="btn primary" type="submit">Add follow-up</button>
        </form>
        </details>
        <div id="aa-toast" style="position:fixed;left:50%;bottom:84px;transform:translate(-50%,16px);opacity:0;transition:opacity .25s ease,transform .25s ease;background:#17202b;color:#f4efe6;padding:10px 18px;border-radius:999px;font-size:15px;z-index:60;pointer-events:none;box-shadow:0 4px 14px rgba(0,0,0,.25)"></div>
        <script>

        document.querySelectorAll("[data-wa-for]").forEach(function (a) { var ta = document.getElementById(a.getAttribute("data-wa-for")); if (!ta) return; var base = a.getAttribute("data-wa-base") || ""; if (base.indexOf("wa.me") === -1) return; ta.addEventListener("input", function () { a.href = base + "?text=" + encodeURIComponent(ta.value); }); });
        var si = document.getElementById("lead-search");
        if (si) { si.addEventListener("input", function () { var q = si.value.toLowerCase(); document.querySelectorAll(".ccard").forEach(function (el) { el.style.display = !q || (el.getAttribute("data-q") || "").indexOf(q) >= 0 ? "" : "none"; }); }); }
        function aaToast(msg) { var t = document.getElementById("aa-toast"); if (!t) return; t.textContent = msg; t.style.opacity = "1"; t.style.transform = "translate(-50%, 0)"; clearTimeout(t._h); t._h = setTimeout(function () { t.style.opacity = "0"; t.style.transform = "translate(-50%, 16px)"; }, 2000); }
        document.querySelectorAll("[data-folderform]").forEach(function (f) { f.addEventListener("submit", function (ev) { ev.preventDefault(); var btn = f.querySelector("button"); if (!btn || btn.disabled) return; btn.disabled = true; btn.textContent = "Creating..."; var cid = f.querySelector("input[name=id]").value; var body = new URLSearchParams(); body.set("id", cid); body.set("ajax", "1"); fetch("/api/contacts/folder", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: body.toString() }).then(function (r) { return r.json(); }).then(function (j) { if (j && j.ok) { aaToast("Folder created"); setTimeout(function () { var w = document.querySelector("[data-folderwrap='" + cid + "']"); if (w) w.innerHTML = "<a class='btn' href='" + j.url + "' target='_blank' rel='noopener'>📁 Folder</a> <label class='btn'>Add file<input type='file' data-fileinput='" + cid + "' style='display:none'></label>"; }, 5000); } else { aaToast("Folder could not be created. Check Connections."); setTimeout(function () { btn.disabled = false; btn.textContent = "Create folder"; }, 5000); } }).catch(function () { aaToast("Folder could not be created. Check Connections."); setTimeout(function () { btn.disabled = false; btn.textContent = "Create folder"; }, 5000); }); }); });
        document.addEventListener("change", function (ev) { var inp = ev.target; if (!inp || !inp.getAttribute || inp.getAttribute("data-fileinput") === null) return; var cid2 = inp.getAttribute("data-fileinput"); var file = inp.files && inp.files[0]; if (!file) return; var lbl = inp.closest ? inp.closest("label") : null; if (lbl) lbl.style.opacity = ".5"; var fd = new FormData(); fd.set("id", cid2); fd.set("file", file); fetch("/api/contacts/upload", { method: "POST", body: fd }).then(function (r) { return r.json(); }).then(function (j) { aaToast(j && j.ok ? "File added to the folder" : "That file could not be added. Check Connections."); if (lbl) lbl.style.opacity = ""; inp.value = ""; }).catch(function () { aaToast("That file could not be added. Check Connections."); if (lbl) lbl.style.opacity = ""; inp.value = ""; }); });
        var fi = document.getElementById("imp-file");
        if (fi) { fi.addEventListener("change", function () { var f = fi.files && fi.files[0]; if (!f) return; var r = new FileReader(); r.onload = function () { document.getElementById("imp-text").value = String(r.result || ""); }; r.readAsText(f); }); }
        </script>
        ${CONFIRM2_JS}
      `));
      }

      if (url.pathname === "/app/deals") {
        const deals = dealsOf(user);
        const open = deals.filter((d) => d.status !== "closed");
        const closed = deals.filter((d) => d.status === "closed");
        const sum = (list, f) => list.reduce((a, d) => a + f(dealMath(user, d)), 0);
        const preContact = contactsOf(user).find((c) => c.id === url.searchParams.get("contact"));
        const contactOptions = (sel) => `<option value="">No linked client</option>` + contactsOf(user).map((c) => `<option value="${esc(c.id)}"${sel === c.id ? " selected" : ""}>${esc(c.name)} (${esc(stageLabel(c.stage))})</option>`).join("");
        const dealForm = (d, action, btn) => `<form method="post" action="${action}" data-done="Deal saved">
          ${d ? `<input type="hidden" name="id" value="${esc(d.id)}">` : ""}
          <label class="flabel">Client</label><select name="contact_id">${contactOptions(d ? d.contact_id : (preContact ? preContact.id : ""))}</select>
          <label class="flabel">Property address</label><input type="text" name="property" value="${esc(d ? d.property : "")}" placeholder="123 Main St, Grand Rapids">
          <label class="flabel">Sale price $</label><input type="number" name="price" inputmode="decimal" step="any" min="0" value="${d && d.price ? esc(d.price) : ""}" placeholder="300000">
          <label class="flabel">Commission rate %</label><input type="number" name="rate" inputmode="decimal" step="any" min="0" value="${d && d.rate !== "" && d.rate != null ? esc(d.rate) : esc(userRate(user))}">
          <label class="flabel">Your split %</label><input type="number" name="split" inputmode="decimal" step="any" min="0" value="${d && d.split !== "" && d.split != null ? esc(d.split) : esc(userSplit(user))}">
          <label class="flabel">Referral fee</label><select name="ref_mode">
            <option value="none"${!d || d.ref_mode === "none" ? " selected" : ""}>No referral fee</option>
            <option value="flex"${d && d.ref_mode === "flex" ? " selected" : ""}>Zillow Flex (by price)</option>
            <option value="custom"${d && d.ref_mode === "custom" ? " selected" : ""}>Custom %</option>
          </select>
          <label class="flabel">Custom referral %</label><input type="number" name="ref_pct" inputmode="decimal" step="any" min="0" value="${d && d.ref_pct ? esc(d.ref_pct) : "0"}">
          <label class="flabel">Other flat deductions $</label><input type="number" name="flat_deductions" inputmode="decimal" step="any" min="0" value="${d && d.flat_deductions ? esc(d.flat_deductions) : "0"}">
          <label class="flabel">Status</label><select name="status"><option value="open"${!d || d.status !== "closed" ? " selected" : ""}>Open, not closed yet</option><option value="closed"${d && d.status === "closed" ? " selected" : ""}>Closed</option></select>
          <h3>Closing countdown</h3>
          <p class="muted">Set an inspection deadline and it is added to your connected calendar automatically as an all-day event. Change the date here and the calendar event moves. Clear it and the event is removed.</p>
          ${DEAL_MILESTONES.map(([k, label]) => `<label class="flabel">${label}</label><input type="date" name="${k}" value="${esc(d ? d[k] || "" : "")}">`).join("")}
          <button class="btn primary" type="submit" style="margin-top:10px">${btn}</button>
        </form>`;
        const dealCard = (d) => {
          const m = dealMath(user, d);
          const rows = [["Gross commission (" + m.rate + "%)", m.gross], ...(m.refFee ? [["Referral fee (" + m.refPct + "%)", -m.refFee]] : []), ...(m.flat ? [["Flat deductions", -m.flat]] : []), ["After referral and deductions", m.net], ["Your share (" + m.split + "%)", m.share], ["Set aside for taxes (30%)", m.tax]];
          const checklist = DEAL_MILESTONES.filter(([k]) => d[k]).map(([k, label]) => {
            const doneIt = (d.checklist_done || {})[k];
            return `<div class="row"><span class="${doneIt ? "done" : ""}">${doneIt ? "✅" : "⬜"} ${esc(label)} · ${esc(d[k])}</span><form class="ifl" method="post" action="/api/deals/checklist" data-done="${doneIt ? "Reopened" : "Marked done"}"><input type="hidden" name="id" value="${esc(d.id)}"><input type="hidden" name="key" value="${k}"><button class="btn" type="submit">${doneIt ? "Undo" : "Done"}</button></form></div>`;
          }).join("");
          return `<div class="card"><strong>${esc(d.property || d.client_name || "Deal")}</strong> <span class="muted">${d.status === "closed" ? "Closed" : "Open"}${d.client_name && d.property ? " · " + esc(d.client_name) : ""} · ${moneyFmt(m.price)}</span>
          ${rows.map(([label, v], i) => `<div class="row" style="padding:3px 0;${label.startsWith("Your share") ? "font-weight:700;border-top:1px solid #ddd2bd;margin-top:4px;padding-top:8px" : ""}"><span>${esc(label)}</span><span>${v < 0 ? "-" : ""}${moneyFmt(Math.abs(v))}</span></div>`).join("")}
          ${checklist ? `<h3>Closing countdown</h3>${checklist}` : ""}
          ${inspectionCalLine(d) ? `<p class="muted">${esc(inspectionCalLine(d))}</p>` : ""}
          <details><summary>Edit this deal</summary>${dealForm(d, "/api/deals/update", "Save changes")}</details>
          <form class="ifl" method="post" action="/api/deals/delete" data-confirm2="1" data-done="Deal deleted"><input type="hidden" name="id" value="${esc(d.id)}"><button class="btn" type="submit">Delete deal</button></form>
          </div>`;
        };
        return sendApp(page("Deals and money", `
        ${head("Deals and money")}
        ${serviceConnected(user, "calendar") ? "" : connectCard("Connect Google Calendar or Outlook to track inspection deadlines automatically.", "Deals and money work right now. Connect Google or Microsoft on Connections and inspection deadlines you set here are added to that calendar automatically.", "calendar")}
        ${url.searchParams.get("inspection") ? `<div class="card"><strong>${url.searchParams.get("inspection") === "synced" ? "📅 Inspection deadline added to your calendar." : url.searchParams.get("inspection") === "no_calendar" ? "Inspection deadline saved. Connect Google or Microsoft on Connections and it will be added to that calendar automatically." : url.searchParams.get("inspection") === "paused" ? "Inspection deadline saved. Calendar sync is off in Settings." : url.searchParams.get("inspection") === "error" ? "Inspection deadline saved. Your calendar could not be reached, the app will retry." : "Inspection deadline saved."}</strong></div>` : ""}
        ${preContact ? `<div class="card"><strong>${esc(preContact.name)} is a past client now. 🎉</strong><br><span class="muted">Add the deal below and the app tracks your expected commission and tax set-aside. The review ask is waiting in Notifications.</span></div>` : ""}
        <div class="card"><strong>${moneyFmt(sum(open, (m) => m.share))} expected</strong> <span class="muted">from ${open.length} open deal${open.length === 1 ? "" : "s"} · set aside ${moneyFmt(sum(open, (m) => m.tax))} for taxes</span><br><span class="muted">${moneyFmt(sum(closed, (m) => m.share))} from ${closed.length} closed deal${closed.length === 1 ? "" : "s"}. Your split and rate defaults live in Settings.</span></div>
        <details class="card"${url.searchParams.get("add") ? " open" : ""}><summary class="btn primary" style="cursor:pointer; display:block; text-align:center">＋ Add a deal</summary>
        <div style="margin-top:12px">${dealForm(null, "/api/deals/add", "Add deal")}</div></details>
        ${open.length ? `<h2>Open deals</h2>${open.map(dealCard).join("")}` : `<p class="muted">No open deals yet. Add one above, or mark a lead Past client and the app will offer to add their deal.</p>`}
        ${closed.length ? `<h2>Closed deals</h2>${closed.map(dealCard).join("")}` : ""}
        ${CONFIRM2_JS}
      `));
      }

      if (url.pathname === "/app/calculator") {
        return sendApp(page("Commission calculator", `
        ${head("Commission calculator")}
        <p class="muted">Type the deal numbers and your share updates as you go. Nothing is saved.</p>
        <div class="card">
          <span class="muted">Sale price</span>
          <input type="number" id="cc-price" inputmode="decimal" placeholder="300000" min="0" step="any">
          <span class="muted">Commission rate %</span>
          <input type="number" id="cc-rate" value="${esc(userRate(user))}" min="0" step="any">
          <span class="muted">Referral fee</span>
          <select id="cc-refmode">
            <option value="none">No referral fee</option>
            <option value="flex">Zillow Flex (by price)</option>
            <option value="custom">Custom %</option>
          </select>
          <div id="cc-refwrap" style="display:none"><span class="muted">Referral %</span>
          <input type="number" id="cc-refpct" value="0" min="0" step="any"></div>
          <span class="muted">Your split %</span>
          <input type="number" id="cc-split" value="${esc(userSplit(user))}" min="0" step="any">
        </div>
        <div class="card" id="cc-out"></div>
        <script>
        (function () {
          var $ = function (id) { return document.getElementById(id); };
          var money = function (n) { return "$" + n.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 }); };
          function flexPct(price) { if (price >= 300000) return 40; if (price >= 225000) return 35; if (price >= 150000) return 30; if (price >= 75000) return 25; return 15; }
          function calc() {
            var price = parseFloat($("cc-price").value) || 0;
            var rate = parseFloat($("cc-rate").value) || 0;
            var mode = $("cc-refmode").value;
            $("cc-refwrap").style.display = mode === "custom" ? "block" : "none";
            var refPct = mode === "flex" ? flexPct(price) : mode === "custom" ? (parseFloat($("cc-refpct").value) || 0) : 0;
            var split = parseFloat($("cc-split").value) || 0;
            var gross = price * rate / 100;
            var refFee = gross * refPct / 100;
            var net = gross - refFee;
            var share = net * split / 100;
            var taxAmt = share * 30 / 100;
            var rows = [
              ["Gross commission", gross],
              ["Referral fee" + (refPct ? " (" + refPct + "%)" : ""), refFee],
              ["Commission after referral", net],
              ["Your share (" + split + "%)", share]
            ];
            $("cc-out").innerHTML = rows.map(function (r, i) { return "<div style='display:flex;justify-content:space-between;padding:6px 0;" + (i === rows.length - 1 ? "font-weight:700;font-size:1.1rem;border-top:1px solid #ddd2bd;margin-top:6px;padding-top:10px" : "") + "'><span>" + r[0] + "</span><span>" + money(r[1]) + "</span></div>"; }).join("") + "<p class='muted' style='margin-top:10px;font-size:0.9rem'>Recommended: put 30% of your share aside for taxes, about " + money(taxAmt) + " on this deal.</p>";
          }
          ["cc-price", "cc-rate", "cc-refpct", "cc-split", "cc-refmode"].forEach(function (id) { var el = $(id); el.addEventListener("input", calc); el.addEventListener("change", calc); });
          calc();
        })();
        </script>
      `));
      }

      if (url.pathname === "/app/receipts") {
        const receipts = user.receipts || [];
        const todayStr = new Date().toLocaleDateString("en-CA", { timeZone: "America/Chicago" });
        const ym = todayStr.slice(0, 7);
        const yr = todayStr.slice(0, 4);
        const monthTotal = receipts.filter((r) => (r.date || "").startsWith(ym)).reduce((s, r) => s + (Number(r.amount) || 0), 0);
        const yearTotal = receipts.filter((r) => (r.date || "").startsWith(yr)).reduce((s, r) => s + (Number(r.amount) || 0), 0);
        const filesProv = providerFor(user, "files");
        const filesConnected = filesProv === "google" || filesProv === "microsoft";
        const driveName = filesProv === "microsoft" ? "OneDrive" : "Google Drive";
        return sendApp(page("Receipts", `
        ${head("Receipts")}
        <div class="card"><strong>$${monthTotal.toFixed(2)} this month</strong> · <span class="muted">$${yearTotal.toFixed(2)} this year</span><br><span class="muted">Snap a photo of a receipt and it is filed in your ${driveName}, in the Receipts folder inside your Agent Assistant folder, with the amount logged here for expense tracking and tax time.</span></div>
        ${filesConnected ? "" : `<div class="card"><strong>Connect Google Drive or OneDrive to save and organize receipt photos.</strong><br><span class="muted">The amounts you log still save here, but a receipt photo only files once Google Drive or OneDrive is connected. Connect it once on Connections and every photo after that saves on its own.</span><br>${connectButtons("files")}</div>`}
        <div class="card"><form class="receiptform" method="post" action="/api/receipts/add" data-done="Receipt saved" enctype="multipart/form-data">
          <label>Take a photo<input type="file" name="photo" accept="image/*" capture="environment"></label>
          <label>Or choose from your gallery<input type="file" name="photo" accept="image/*,.pdf"></label>
          <label>Amount $<input type="number" name="amount" step="0.01" min="0" inputmode="decimal" placeholder="0.00"></label>
          <label>Date<input type="date" name="date" value="${todayStr}"></label>
          <label>What was it for?<input type="text" name="note" placeholder="Listing photos, gas, signs..."></label>
          <button class="btn primary" type="submit">Save receipt</button>
        </form></div>
        ${receipts.length ? receipts.map((r) => `<div class="card"><strong>$${(Number(r.amount) || 0).toFixed(2)}</strong> <span class="muted">${esc(r.date || "")}</span>${r.note ? `<br>${esc(r.note)}` : ""}<br>${r.file_url ? `<a href="${esc(acctLink(r.file_url, user))}" target="_blank" rel="noopener">View receipt</a> · ` : `<span class="muted">No photo saved</span> · `}<form class="inline" method="post" action="/api/receipts/delete" data-confirm2="1" data-done="Receipt removed"><input type="hidden" name="rid" value="${esc(r.id)}"><button class="btn" type="submit">Delete</button></form></div>`).join("") : `<p class="muted">No receipts yet. Add your first one above.</p>`}
        ${CONFIRM2_JS}
      `));
      }

      if (url.pathname === "/app/settings") {
        const prefs = user.prefs || {};
        const chk = (v) => (v !== false ? " checked" : "");
        const winS = oooWindow(user);
        const oooState = !user.ooo || !user.ooo.enabled ? "Off" : winS && Date.now() >= winS.startMs && Date.now() <= winS.endMs ? "On right now" : "Switch on, outside its dates";
        return sendApp(page("Settings", `
        ${head("Settings")}
        <h2>Notifications on this device</h2>
        <div class="card"><span class="muted" id="pushstatus">Checking this device…</span><br><button class="btn" id="pushbtn" type="button" style="display:none">Turn on notifications</button> <button class="btn" id="pushtest" type="button" style="display:none">Send a test</button></div>
        <script>
        (function () {
          var status = document.getElementById('pushstatus');
          var btn = document.getElementById('pushbtn');
          var test = document.getElementById('pushtest');
          if (!('serviceWorker' in navigator) || !('PushManager' in window)) { status.textContent = 'This browser does not support push notifications. Open the app in Chrome to turn them on.'; return; }
          function urlB64ToUint8Array(b64) {
            var pad = '='.repeat((4 - (b64.length % 4)) % 4);
            var raw = atob((b64 + pad).replace(/-/g, '+').replace(/_/g, '/'));
            var arr = new Uint8Array(raw.length);
            for (var i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
            return arr;
          }
          var reg = null;
          navigator.serviceWorker.register('/sw.js').then(function (r) {
            reg = r;
            return r.pushManager.getSubscription();
          }).then(function (sub) {
            if (sub) { status.textContent = 'Notifications are on for this device.'; test.style.display = ''; }
            else { status.textContent = 'Notifications are off for this device.'; btn.style.display = ''; }
          }).catch(function () { status.textContent = 'Notifications could not be set up in this browser.'; });
          btn.addEventListener('click', function () {
            Notification.requestPermission().then(function (perm) {
              if (perm !== 'granted') { status.textContent = 'Permission was not granted in this browser.'; return; }
              fetch('/api/push/vapid').then(function (r) { return r.json(); }).then(function (v) {
                return reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: urlB64ToUint8Array(v.publicKey) });
              }).then(function (sub) {
                return fetch('/api/push/subscribe', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(sub) });
              }).then(function () {
                status.textContent = 'Notifications are on for this device.'; btn.style.display = 'none'; test.style.display = '';
              }).catch(function () { status.textContent = 'Something went wrong turning notifications on.'; });
            });
          });
          test.addEventListener('click', function () {
            fetch('/api/push/test', { method: 'POST' }).then(function () { status.textContent = 'Test sent. It should arrive within a few seconds.'; });
          });
        })();
        </script>
        <h2>What buzzes you</h2>
        ${serviceConnected(user, "mail") ? "" : `<p class="muted">New lead and new email buzzes need your email connected. Connect Gmail or Outlook and they switch on.</p>${connectButtons("mail")}`}
        <form method="post" action="/api/settings/prefs">
          <div class="card">
          <label><input type="checkbox" name="push_leads"${chk(prefs.push_leads)}> New leads, the moment one lands</label><br>
          <label><input type="checkbox" name="push_emails"${chk(prefs.push_emails)}> New emails from real people</label><br>
          <label><input type="checkbox" name="push_followups"${chk(prefs.push_followups)}> Follow-up reminders, when a follow-up comes due</label><br>
          <label><input type="checkbox" name="push_candidates"${chk(prefs.push_candidates)}> Emails that need your answer</label><br>
          <label><input type="checkbox" name="overlap_warnings_optin"${prefs.overlap_warnings_optin === true ? " checked" : ""}> Warn me about overlapping events</label><br><span class="muted">Off unless you turn it on. When on, the home screen and Daily Brief point out events that overlap today.</span><br>
          <label><input type="checkbox" name="hide_promo_email"${prefs.hide_promo_email !== false ? " checked" : ""}> Hide promotional and bulk email</label><br><span class="muted">On by default. Promotions, social digests, newsletters, ads, and sign-in codes stay out of Emails, the bell, Daily Brief, and push. Real people, new leads, ShowingTime, title, and closing mail always show. Turn it off to see everything.</span>
          </div>
          <h2>Inspection deadlines</h2>
          <div class="card">
          <label><input type="checkbox" name="inspection_calendar"${chk(prefs.inspection_calendar)}> Add inspection deadlines to my calendar automatically</label><br>
          ${serviceConnected(user, "calendar") ? "" : `<span class="muted">This needs a connected calendar. Connect Google or Microsoft and deadlines sync on their own.</span><br>${connectButtons("calendar")}<br>`}
          <span class="muted">When a deal has an inspection deadline, or an email clearly states one for a deal, the app adds an all-day "Inspection Contingency Due" event to your connected Google or Outlook calendar and keeps it in sync. Turning this off pauses new sync and leaves existing events alone.</span>
          </div>
          <h2>Client info check</h2>
          <div class="card">
          <label><input type="checkbox" name="client_info_check"${chk(prefs.client_info_check)}> Check my clients' info once a day</label><br>
          <span class="muted">Once a day the app checks cards against your lead alert emails, where name, email, and phone arrive together, and flags real mix-ups only, like one person's email on another person's card, or an alert showing different or missing contact info for the same person. Nickname or business emails, couples sharing a phone or email, and notes mentioning other people never flag. Anything it finds shows in Notifications for your OK. It never changes a client's info on its own.</span>
          </div>
          <h2>Suggested replies</h2>
          <div class="card">
          <label><input type="radio" name="ai_model" value="fast"${prefs.ai_model !== "smart" ? " checked" : ""}> Fast drafts, cheapest, a fraction of a cent each</label><br>
          <label><input type="radio" name="ai_model" value="smart"${prefs.ai_model === "smart" ? " checked" : ""}> Smarter drafts, still under a cent each</label>
          <br><span class="muted">${user.ai_key ? "Uses your own AI key from Connections." : `Connect Claude to get suggested replies. Add your Claude API key and drafts switch on.`}</span>${user.ai_key ? "" : `<br>${connectButtons("ai")}`}
          </div>
          <h2>New lead intro email</h2>
          <div class="card">
          <span class="muted">This is the draft the app starts from when you send an intro from the Leads page. Change any of it. {first} is their first name, {name} their full name, {agent} your name, {source} where they came from, {property} what they asked about, and {opening} is a sentence the app writes to fit where they came from.</span>
          <textarea name="intro_template" rows="5" placeholder="Hi {first}, this is...">${esc(prefs.intro_template || DEFAULT_INTRO_TEMPLATE)}</textarea>
          <button class="btn" type="button" id="ai-intro-btn">Improve with AI</button>${user.ai_key ? "" : ` <span class="muted">Connect Claude first.</span> ${connectButtons("ai")}`} <span class="muted" id="ai-intro-status"></span>
          </div>
          <h2>Your money defaults</h2>
          <div class="card">
          <span class="muted">Set these once. Every deal and the commission calculator start from them, and you can still change them on any single deal.</span>
          <label class="flabel">Your split %</label><input type="number" name="split_pct" inputmode="decimal" step="any" min="0" max="100" value="${esc(userSplit(user))}">
          <label class="flabel">Default commission rate %</label><input type="number" name="commission_rate" inputmode="decimal" step="any" min="0" max="100" value="${esc(userRate(user))}">
          </div>
          <button class="btn primary" type="submit">Save settings</button>
        </form>
        <h2>Your data backup</h2>
        <div class="card"><span class="muted">Download a copy of your leads, deals, follow-ups, receipts log, and settings. Account tokens and keys are never included.</span><br><a class="btn" href="/api/backup/my-data" style="margin-top:8px">Download my data</a></div>
        <h2>Email signature</h2>
        <form method="post" action="/api/settings/signature" data-done="Signature saved">
        <div class="card">
        <label><input type="checkbox" name="sig_enabled"${(user.signature || {}).enabled ? " checked" : ""}> Add my signature to emails the app sends</label>
        <label class="flabel">Your name</label><input type="text" name="sig_name" value="${esc((user.signature || {}).name || "")}" placeholder="Your name">
        <label class="flabel">Phone</label><input type="tel" name="sig_phone" value="${esc((user.signature || {}).phone || "")}" placeholder="(218) 555-0100">
        <label class="flabel">Brokerage</label><input type="text" name="sig_brokerage" value="${esc((user.signature || {}).brokerage || "")}" placeholder="Your brokerage">
        <span class="muted">When it is on, your name, phone, and brokerage ride at the bottom of every email sent from inside this app, intro emails, lead emails, replies, and the welcome and review emails. It only applies to emails sent from the app itself. Emails you send from your regular email app are never touched.</span>
        <br><button class="btn" type="submit" style="margin-top:10px">Save signature</button>
        </div>
        </form>
        <h2>Review links</h2>
        <div class="card">
        <span class="muted">Your review page links. When a client closes, the app drafts their review ask email with these in it and asks you before sending. Paste a link and tap Save link. It stays here so you can see it is saved.</span>
        ${[["google", "Google"], ["zillow", "Zillow"], ["realtor", "Realtor.com"]].map(([k, label]) => `<form method="post" action="/api/settings/review-link" data-done="Link saved"><input type="hidden" name="which" value="${k}"><label class="flabel">${label}</label><div class="linkrow"><input type="url" name="link" value="${esc((user.review_links || {})[k] || "")}" placeholder="https://..."><button class="btn" type="submit">Save link</button></div></form>`).join("")}
        </div>
        <script>
        (function () { var btn = document.getElementById("ai-intro-btn"); if (!btn) return; var ta = document.querySelector("textarea[name=intro_template]"); var st = document.getElementById("ai-intro-status"); btn.addEventListener("click", function () { btn.disabled = true; st.textContent = "Thinking..."; fetch("/api/settings/intro-ai", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "text=" + encodeURIComponent(ta.value) }).then(function (r) { return r.json(); }).then(function (d) { btn.disabled = false; if (d && d.ok) { ta.value = d.text; st.textContent = "Improved. Give it a read, then tap Save settings."; } else { st.textContent = (d && d.error) || "That did not work. Try again."; } }).catch(function () { btn.disabled = false; st.textContent = "That did not work. Try again."; }); }); })();
        </script>
        <h2>Out of office</h2>
        <div class="card"><strong>Status:</strong> ${esc(oooState)}<br><span class="muted">Set your dates, hours, and the reply message.</span><br><a href="/app/ooo">Open out of office</a></div>
        <h2>Account</h2>
        <div class="card"><a href="/app/connections">Connections, accounts and AI key</a><br><a href="/auth/signout">Sign out</a></div>
      `));
      }

      if (url.pathname === "/app/ooo") {
        const o = user.ooo || {};
        const winO = oooWindow(user);
        const active = winO && Date.now() >= winO.startMs && Date.now() <= winO.endMs;
        const fmtInstant = (ms) => new Date(ms).toLocaleString("en-US", { weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZone: DEFAULT_TZ });
        const statusLine = !o.enabled ? "Out of office is off." : active ? `On right now, through ${esc(fmtInstant(winO.endMs))}.` : winO ? `Switch is on. Your window is ${esc(fmtInstant(winO.startMs))} to ${esc(fmtInstant(winO.endMs))}.` : "Switch is on, but the dates need a fix.";
        const defaultMsg = "Hi, thanks for your email. I am out of the office and will reply when I return. If you need help sooner, please call me.";
        return sendApp(page("Out of office", `
        ${head("Out of office")}
        ${serviceConnected(user, "mail") ? "" : connectCard("Connect Gmail or Outlook to send out of office replies automatically.", "Connect Gmail or Outlook on Connections and people who email you get your out of office message. You can set your dates and message below either way.", "mail")}
        <div class="card"><strong>${statusLine}</strong><br><span class="muted">While it is on, each person who emails you gets your message once. Newsletters and automated mail never get a reply. Replies go out within about 15 minutes.</span></div>
        <form method="post" action="/api/ooo">
          <div class="card">
          <label><input type="checkbox" name="enabled"${o.enabled ? " checked" : ""}> <strong>Out of office on</strong></label>
          <br><span class="muted">Starts</span>
          <input type="date" name="start_date" value="${esc(o.start_date || "")}">
          <input type="time" name="start_time" value="${esc(o.start_time || "")}">
          <span class="muted">Ends</span>
          <input type="date" name="end_date" value="${esc(o.end_date || "")}">
          <input type="time" name="end_time" value="${esc(o.end_time || "")}">
          <span class="muted">Your reply message</span>
          <textarea name="message" rows="6">${esc(o.message || defaultMsg)}</textarea>
          </div>
          <button class="btn primary" type="submit">Save</button>
        </form>
      `));
      }

      if (url.pathname === "/app/files") {
        const q = (url.searchParams.get("q") || "").trim();
        const prov = providerFor(user, "files");
        const driveName = prov === "microsoft" ? "OneDrive" : "Google Drive";
        const kindOf = (mt) => mt === "application/vnd.google-apps.folder" ? "Folder" : mt === "application/vnd.google-apps.document" ? "Google Doc" : mt === "application/vnd.google-apps.spreadsheet" ? "Google Sheet" : mt === "application/vnd.google-apps.presentation" ? "Google Slides" : mt === "application/pdf" ? "PDF" : (mt || "").startsWith("image/") ? "Image" : "File";
        const fmtDay = (iso) => (iso ? new Date(iso).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: DEFAULT_TZ }) : "");
        const deletable = new Set();
        const fileCard = (f) => `<div class="card"><strong>${esc(f.name)}</strong><br><span class="muted">${esc(kindOf(f.mimeType))} · ${esc(fmtDay(f.modifiedTime))}</span><br><a href="${esc(acctLink(f.webViewLink || "#", user))}" target="_blank" rel="noopener">Open</a>${f.mimeType === "application/vnd.google-apps.folder" && deletable.has(f.id) ? ` · <form class="inline" method="post" action="/api/files/folder-delete" data-confirm2="1" data-done="Folder deleted"><input type="hidden" name="id" value="${esc(f.id)}"><button class="btn" type="submit">Delete folder</button></form>` : ""}</div>`;
        let body = "";
        if (prov !== "google" && prov !== "microsoft") {
          body = `<div class="card"><strong>Connect Google Drive to organize all of your clients' files.</strong><br><span class="muted">Connect Google Drive or OneDrive on Connections and lead folders, receipt photos, and files all save in one Agent Assistant folder there.</span><br>${connectButtons("files")}</div>`;
        } else {
          try { await restructureFolders(store, user); } catch (e) { /* best-effort */ }
          if (!user.app_folder_id) {
            body = `<div class="card"><strong>Could not load your files.</strong><br><span class="muted">Your files could not be reached just now. Give it a moment and refresh.</span></div>`;
          } else if (q) {
            let results = [], failed = false;
            try { results = await scopedFileSearch(store, user, q); } catch (e) { failed = true; }
            body = `<h2>Results for "${esc(q)}"</h2>` + (failed ? `<div class="card"><strong>Search did not go through.</strong><br><span class="muted">Give it a moment and try again.</span></div>` : results.length ? results.map(fileCard).join("") : `<p class="muted">Nothing in your Agent Assistant folder matches that.</p>`);
          } else {
            let rootKids = [], leadKids = [], receiptKids = [], failed = false;
            try {
              rootKids = await folderChildren(store, user, user.app_folder_id);
              if (user.leads_folder_id) leadKids = await folderChildren(store, user, user.leads_folder_id);
              if (user.receipts_folder_id) receiptKids = await folderChildren(store, user, user.receipts_folder_id);
            } catch (e) { failed = true; }
            const subIds = new Set([user.leads_folder_id, user.receipts_folder_id].filter(Boolean));
            rootKids = rootKids.filter((f) => !subIds.has(f.id));
            const systemIds = new Set([user.app_folder_id, user.leads_folder_id, user.receipts_folder_id].filter(Boolean));
            for (const c of user.contacts || []) if (c.folder_id) systemIds.add(c.folder_id);
            const parentOpts = [];
            if (user.app_folder_id) parentOpts.push({ id: user.app_folder_id, label: "Main folder" });
            if (user.leads_folder_id) parentOpts.push({ id: user.leads_folder_id, label: "Inside Leads" });
            if (user.receipts_folder_id) parentOpts.push({ id: user.receipts_folder_id, label: "Inside Receipts" });
            for (const [items, sec] of [[rootKids, "Main folder"], [leadKids, "Leads"], [receiptKids, "Receipts"]]) for (const f of items) if (f.mimeType === "application/vnd.google-apps.folder") { if (!systemIds.has(f.id)) deletable.add(f.id); parentOpts.push({ id: f.id, label: sec + " / " + f.name }); }
            var createForm = `<form method="post" action="/api/files/folder-create" data-done="Folder created"><div class="card"><strong>New folder</strong><br><input type="text" name="name" placeholder="Folder name" maxlength="80" required><select name="parent">${parentOpts.map((o) => `<option value="${esc(o.id)}">${esc(o.label)}</option>`).join("")}</select><button class="btn primary" type="submit">Create folder</button><br><span class="muted">Folders can only be created and deleted inside your Agent Assistant folder.</span></div></form>`;
            const section = (title, items, empty) => `<h2>${title}</h2>` + (items.length ? items.map(fileCard).join("") : `<p class="muted">${empty}</p>`);
            body = `<div class="card"><strong>Your Agent Assistant folder</strong><br><span class="muted">Everything the app saves lives in this one folder in your ${driveName}. Lead folders and receipts go inside it. You can open it in ${driveName} anytime, outside the app too.</span>${user.app_folder_url ? `<br><a class="btn" href="${esc(acctLink(user.app_folder_url, user))}" target="_blank" rel="noopener">Open the folder</a>` : ""}</div>`
              + (failed ? `<div class="card"><strong>Could not load your files.</strong><br><span class="muted">Give it a moment and refresh.</span></div>` : createForm + section("In the folder", rootKids, "Nothing saved at the top level yet.") + section("Leads", leadKids, "No lead folders yet. They appear here as leads are added.") + section("Receipts", receiptKids, "No receipt photos saved yet."));
          }
        }
        return sendApp(page("Files", `
        ${head("Files")}
        <form method="get" action="/app/files">
          <input type="text" name="q" placeholder="Search inside your Agent Assistant folder" value="${esc(q)}">
          <button class="btn primary" type="submit">Search</button>
        </form>
        ${body}
        ${CONFIRM2_JS}
      `));
      }

      if (url.pathname === "/app/flow") {
        let unread = [], flowError = "";
        let promoHidden = 0; try { const rawUnread = await mailUnread(store, user); const filtered = filterPromoMail(user, rawUnread); unread = filtered.visible; promoHidden = filtered.hidden; } catch (e) { flowError = String(e.message || e); }
        const skips = activeSnoozes(user);
        const skipIds = new Set(skips.map((s) => s.id));
        const doneIds = user.flow_done || [];
        const queue = unread.filter((m) => !skipIds.has(m.id) && !doneIds.includes(m.id));
        const handledHere = unread.filter((m) => doneIds.includes(m.id)).length;
        let inner = "";
        if (!serviceConnected(user, "mail")) {
          inner = connectCard(...CONNECT_MAIL);
        } else if (flowError) {
          inner = `<div class="card"><strong>Could not load your unread email.</strong><br><span class="muted">Give it a moment and refresh. If it keeps happening, check the Connections page.</span></div>`;
        } else if (!unread.length) {
          inner = `<div class="card"><strong>Inbox clear.</strong><br><span class="muted">No unread emails need you. Nice work.</span>${promoHiddenNote(promoHidden)}</div>`;
        } else if (!queue.length) {
          inner = `<div class="card"><strong>That is everything.</strong><br><span class="muted">You have opened and dealt with every unread email in this pass${handledHere ? ` (${handledHere} handled)` : ""}${skips.length ? `, with ${skips.length} skipped` : ""}. Anything still marked unread in Gmail catches up shortly.</span>${skips.length ? `<br><form class="inline" method="post" action="/api/flow/reset"><button class="btn" type="submit">Review the skipped ones</button></form>` : ""}</div>`;
        } else {
          const focusId = url.searchParams.get("focus");
          const cur = (focusId && queue.find((m) => m.id === focusId)) || queue[0];
          let full = null;
          try { full = await mailFull(store, user, cur.id); } catch {}
          let sumText = (user.summaries || {})[cur.id] || "";
          if (!sumText && user.ai_key && full && full.body && full.body.length > 600) {
            try {
              sumText = await aiSummarize(user, full);
              user.summaries = user.summaries || {};
              user.summaries[cur.id] = sumText;
              const skeys = Object.keys(user.summaries);
              if (skeys.length > 100) for (const k of skeys.slice(0, skeys.length - 100)) delete user.summaries[k];
              saveStore(store);
            } catch {}
          }
          const bodyHtml = !full
            ? `<div class="mailbody">(could not load the email body)</div>`
            : sumText
              ? `<div class="mailbody"><strong>Summary:</strong> ${esc(sumText)}</div><details><summary>Read the full email</summary><div class="mailbody">${renderMailBody(full.body)}</div></details>`
              : `<div class="mailbody">${renderMailBody(full.body)}</div>`;
          const s = (user.suggestions || {})[cur.id];
          const suggestUi = user.ai_key
            ? `<form class="inline" method="post" action="/api/ai/suggest"><input type="hidden" name="mid" value="${esc(cur.id)}"><input type="hidden" name="back" value="flow"><button class="btn" type="submit">Suggest a reply</button></form>`
            : `<p class="muted">Connect Claude to get suggested replies and summaries.</p>${connectButtons("ai")}`;
          const card = !s ? "" : s.error
            ? `<div class="card"><strong>Suggested reply did not work.</strong><br><span class="muted">${esc(s.error)}</span></div>`
            : `<div class="card">${s.action ? `<strong>Suggested move:</strong> ${esc(s.action)}<br>` : ""}${s.send_failed ? `<p><strong>That reply did not send.</strong> <span class="muted">Your words are saved here. Try again.</span></p>` : ""}<form method="post" action="/api/ai/send"><input type="hidden" name="mid" value="${esc(cur.id)}"><input type="hidden" name="back" value="flow"><textarea name="body" rows="7">${esc(s.draft)}</textarea><button class="btn primary" type="submit">Send reply and next</button></form><form class="inline" method="post" action="/api/ai/dismiss" data-done="Draft dismissed"><input type="hidden" name="mid" value="${esc(cur.id)}"><button class="btn" type="submit">Dismiss draft</button></form></div>`;
          const flowIntel = mailIntel({ ...cur, snippet: sumText || cur.snippet || (full && full.body ? full.body.slice(0, 600) : "") }, (user.candidates || []).find((c) => c.id === cur.id && c.status === "pending"));
          const flowCal = flowIntel.scheduling && flowIntel.date ? `<form class="inline" method="post" action="/api/calendar/add" data-done="Added to your calendar"><input type="hidden" name="cid" value="${esc(cur.id)}"><input type="hidden" name="title" value="${esc(plain(cur.subject))}"><input type="hidden" name="date" value="${esc(flowIntel.date)}"><input type="hidden" name="time" value="${esc(flowIntel.time)}"><button class="btn primary" type="submit">Add to calendar${flowIntel.whenLabel ? ` (${esc(flowIntel.whenLabel)})` : ""}</button></form>` : "";
          inner = `
        <p class="muted">${queue.length === 1 ? "Last email in this pass" : `${queue.length} to go in this pass`} · ${unread.length} unread total</p>${promoHiddenNote(promoHidden)}
        <div class="card"><strong>${esc(cur.subject)}</strong><br><span class="muted">From ${esc(senderName(cur.from))}${fmtMailDate(cur.date) ? ` · ${esc(fmtMailDate(cur.date))}` : ""}</span>
        ${mailIntelHtml(flowIntel)}${flowCal}
        ${bodyHtml}</div>
        ${suggestUi}
        ${card}
        <form class="inline" method="post" action="/api/flow/done"><input type="hidden" name="mid" value="${esc(cur.id)}"><button class="btn primary" type="submit">Done, next email</button></form>
        <form class="inline" method="post" action="/api/flow/skip"><input type="hidden" name="mid" value="${esc(cur.id)}"><button class="btn" type="submit">Skip for now</button></form>`;
        }
        return sendApp(page("Inbox flow", `
        ${head("Inbox flow")}
        ${inner}
        <p><a href="/app/emails">See the full email list instead</a></p>
      `));
      }

      if (url.pathname === "/app/connections") {
        return sendApp(page("Connections", `
        ${head("Connections")}
        <div class="card"><strong>Google:</strong> ${googleConnected(user) ? `connected as ${esc(user.google_email || user.email)}<br><span class="muted">Gmail, Google Calendar, and Drive. The app never sees your Google password.</span><br><a class="btn" href="/connect/google">Reconnect Google</a><br><span class="muted">Reconnect to grant a permission your first connection did not include, like saving files to Drive for lead folders and receipts.</span>` : `not connected.<br><span class="muted">Connect Google to use Gmail, Google Calendar, and Drive here, whatever you signed in with.</span><br><a class="btn" href="/connect/google">Connect Google</a>`}</div>
        <div class="card"><strong>Microsoft:</strong> ${msConnected(user) ? `connected as ${esc(user.ms.email)}<br><span class="muted">Outlook mail, Outlook calendar, and OneDrive. The app never sees your Microsoft password.</span><br><a class="btn" href="/auth/disconnect-ms">Disconnect Microsoft</a>` : MS_CLIENT_ID ? `not connected.<br><span class="muted">Connect Microsoft to use Outlook mail, Outlook calendar, and OneDrive here, whatever you signed in with.</span><br><a class="btn" href="/auth/microsoft">Connect Microsoft</a>` : `<span class="muted">not switched on for this app yet.</span>`}</div>
        ${googleConnected(user) && msConnected(user) ? `<div class="card"><strong>Which one should the app use?</strong><br><span class="muted">Both are connected. Pick which provider each part of the app reads from.</span><form method="post" action="/api/settings/providers"><label class="muted">Email</label><select name="prov_mail"><option value="google"${providerFor(user, "mail") === "google" ? " selected" : ""}>Google (Gmail)</option><option value="microsoft"${providerFor(user, "mail") === "microsoft" ? " selected" : ""}>Microsoft (Outlook)</option></select><label class="muted">Calendar</label><select name="prov_calendar"><option value="google"${providerFor(user, "calendar") === "google" ? " selected" : ""}>Google Calendar</option><option value="microsoft"${providerFor(user, "calendar") === "microsoft" ? " selected" : ""}>Microsoft (Outlook)</option></select><label class="muted">Files</label><select name="prov_files"><option value="google"${providerFor(user, "files") === "google" ? " selected" : ""}>Google Drive</option><option value="microsoft"${providerFor(user, "files") === "microsoft" ? " selected" : ""}>Microsoft (OneDrive)</option></select><br><button class="btn primary" type="submit">Save choices</button></form></div>` : ""}
        <div class="card" id="ai"><strong>AI suggested replies:</strong> ${user.ai_key
          ? `connected, key ending in ${esc(user.ai_key_hint)}. Your drafts run on your own AI account, so the AI provider bills you directly, usually a fraction of a cent per draft.<br><form class="inline" method="post" action="/api/ai/key"><input type="hidden" name="remove" value="1"><button class="btn" type="submit">Remove key</button></form>`
          : `not connected. The AI features, suggested replies and email summaries, run on your own Claude account, and an API key is what connects it. Signing in to Claude with Google is not enough by itself.<br><span class="muted">1. Open the Claude console and sign in.<br>2. Under Billing, add a payment method and a small credit.<br>3. Under Settings, API Keys, create a key and copy it.<br>4. Paste it here.</span><br><a class="btn" href="https://console.anthropic.com/settings/keys" target="_blank" rel="noopener">Open the Claude console</a><form method="post" action="/api/ai/key"><input type="password" name="key" placeholder="Paste your API key (sk-ant-...)" autocomplete="off"><button class="btn primary" type="submit">Connect Claude</button></form>`}
        </div>
        <div class="card"><strong>WhatsApp:</strong> <span class="muted">nothing to connect here. Sign into WhatsApp to text your clients. Text buttons open WhatsApp in a new tab, and the first time it will ask you to sign in or scan the code with your phone.</span><br><a class="btn" href="https://web.whatsapp.com/" target="_blank" rel="noopener">Open WhatsApp</a></div>
        <div class="card"><strong>ShowingTime:</strong> <span class="muted">nothing to connect here. Sign into ShowingTime to schedule showings. Confirmed showing emails still land on your calendar through your email connection.</span><br><a class="btn" href="https://agent.showingtime.com" target="_blank" rel="noopener">Open ShowingTime</a></div>
        <div class="card"><strong>FollowUpBoss, Facebook, Zillow, Realtor.com:</strong> <span class="muted">not connected in this version, so there is nothing to sign into here. Zillow, Realtor.com, and FollowUpBoss leads arrive through your email connection as alerts, so connect Gmail or Outlook above and they land on the Leads page. A FollowUpBoss export file can also be imported on the Leads page.</span></div>
        <p><a href="/auth/signout">Sign out</a> · <a href="/auth/disconnect">Remove this account</a></p>
      `));
      }
    }

    return sendHtml(res, 404, page("Not found", "<p>That page does not exist.</p>"));
  } catch (e) {
    return sendHtml(res, 500, page("Something went wrong", `<p class="muted">Something went wrong on our end. Try again in a moment.</p>`));
  }
});

initStore().then(() => {
  server.listen(PORT, () => {
    console.log(`agent-app listening on ${BASE_URL} (port ${PORT})`);
    if (!CLIENT_ID) console.log("GOOGLE_CLIENT_ID is not set: sign-in is disabled until it is configured.");
  });
});
