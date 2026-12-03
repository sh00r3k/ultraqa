#!/usr/bin/env node
// ultraQA browser/UI crawler — the "hands" of the manual tester.
//
// Runs locally with Playwright and Chromium. It signs
// Telegram WebApp initData (signed with the dev bot token), injects it so the
// example Mini App authenticates as the seeded non-admin test user, then clicks
// through the screens breadth-first and captures UI behavior bugs:
//   - JS console errors / uncaught exceptions   (check=console-error)
//   - failed network requests 4xx/5xx            (check=http-4xx | http-5xx)
//   - page crashes / stuck loads                 (check=ui-crash)
// Each candidate is POSTed to ultraQA /findings/ingest, where the existing
// evidence-grounded verifier triages it (source/logs → confirm/auto-close).
//
// Config via env (secrets NEVER in repo):
//   TELEGRAM_BOT_TOKEN  dev bot token (to sign initData)
//   APP_URL             URL of an authorized dev Mini App
//   ULTRAQA_URL         http://127.0.0.1:8007          (ultraQA Compose endpoint)
//   ULTRAQA_TOKEN       admin JWT (ultraQA JWT signing key)
//   TG_ID               disposable test user id (default 999000111)
//   MAX_CLICKS          interactive elements to exercise (default 120)
//   MAX_ROUTES          route screens to BFS (default 40)
//   SCENARIO_FLOWS      gate the MUTATING scenario journeys (default OFF; the
//                       24/7 mock-dev runner sets it to 1 — payments are mocked)
//   PARTNER_APP_URL     optional partner origin (partners.*) — gated /cabinet crawl
//   PARTNER_LOGIN/PARTNER_PASSWORD  partner creds for POST /api/partner/auth/login

import crypto from "node:crypto";
import { chromium } from "playwright";

const BOT = process.env.TELEGRAM_BOT_TOKEN || "";
const APP_URL = process.env.APP_URL;
const UQ = (process.env.ULTRAQA_URL || "http://127.0.0.1:8007").replace(/\/$/, "");

// Self-mint an admin JWT when no token is supplied but the shared JWT_SECRET is
// so the crawler can run without a separate token helper.
function b64url(buf) {
  return Buffer.from(buf).toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function mintToken(secret, ttl = 1800) {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const claims = b64url(JSON.stringify({
    sub: "ui-crawler", tenant: "platform", role: "admin",
    exp: Math.floor(Date.now() / 1000) + ttl,
  }));
  const body = `${header}.${claims}`;
  const sig = b64url(crypto.createHmac("sha256", secret).update(body).digest());
  return `${body}.${sig}`;
}
const TOKEN = process.env.ULTRAQA_TOKEN ||
  (process.env.JWT_SECRET ? mintToken(process.env.JWT_SECRET) : "");
const TG_ID = Number(process.env.TG_ID || 999000111);
const MAX_CLICKS = Number(process.env.MAX_CLICKS || 120);

// Build identity: resolved once at start via GET {ULTRAQA_URL}/version and
// stamped onto every /coverage/ui + /findings/ingest POST (§1c). On failure we
// leave it null and omit the field — the server resolves/falls back to "unknown".
let SUT_VERSION = null;
async function resolveSutVersion() {
  try {
    const r = await fetch(`${UQ}/version`, {
      headers: { authorization: `Bearer ${TOKEN}` },
    });
    if (r.ok) {
      const j = await r.json();
      if (j && typeof j.sut_version === "string" && j.sut_version) SUT_VERSION = j.sut_version;
    }
  } catch { /* server resolves/falls back to "unknown" */ }
  return SUT_VERSION;
}

if (!APP_URL) {
  console.error("APP_URL required");
  process.exit(2);
}

if (!BOT) {
  console.error("TELEGRAM_BOT_TOKEN required");
  process.exit(2);
}

function buildInitData() {
  const fields = {
    user: JSON.stringify({
      id: TG_ID,
      first_name: "ultraQA",
      last_name: "Bot",
      username: "ultraqa_disposable",
      language_code: "en",
    }),
    auth_date: Math.floor(Date.now() / 1000).toString(),
    query_id: "AAEcDEF",
    chat_instance: "8428209589180549439",
    chat_type: "sender",
  };
  const dcs = Object.keys(fields)
    .sort()
    .map((k) => `${k}=${fields[k]}`)
    .join("\n");
  const secret = crypto.createHmac("sha256", "WebAppData").update(BOT).digest();
  fields.hash = crypto.createHmac("sha256", secret).update(dcs).digest("hex");
  return new URLSearchParams(fields).toString();
}

const findings = new Map(); // dedup by check@key

function record(check, target, title, severity = "warning") {
  const k = `${check}@${target}`;
  if (findings.has(k)) return;
  findings.set(k, { severity, check, target, title: title.slice(0, 180) });
}

const postedKeys = new Set(); // incremental flush: a mid-run kill never loses findings
async function postFindings() {
  let posted = 0;
  for (const [k, f] of findings.entries()) {
    if (postedKeys.has(k)) continue;
    try {
      const body = { ...f, signature: `${f.check}@${f.target}` };
      if (SUT_VERSION) body.sut_version = SUT_VERSION;
      const r = await fetch(`${UQ}/findings/ingest`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify(body),
      });
      if (r.ok) { postedKeys.add(k); posted++; }
    } catch (e) {
      console.error("post failed", String(e).slice(0, 120));
    }
  }
  return posted;
}

function apiRoute(url) {
  try {
    const u = new URL(url);
    return u.pathname.replace(/^\/api/, "").replace(/\/\d+(?=\/|$)/g, "/:id") || "/";
  } catch {
    return url.slice(0, 80);
  }
}

// ── UI coverage ledger (the version-tied click denominator, §2a/§2e) ──────────
// SEED = the FULL static user surface (every route + bottom-nav tab + modal /
// wizard-step). We POST every entry as status:"expected" once at start; visiting
// a route, clicking a tab, opening a modal, or running a scenario upgrades it.
// Anything left "expected" at the end is the "never reached" set.
const SEED = [
  // ROUTES (kind=route) — the 24 user routes from the coverage map.
  { kind: "route", path: "/tariffs", label: "Plans" },
  { kind: "route", path: "/cases", label: "Cases" },
  { kind: "route", path: "/bonus", label: "Referral bonus" },
  { kind: "route", path: "/account", label: "Account" },
  { kind: "route", path: "/account/subscriptions", label: "My subscriptions" },
  { kind: "route", path: "/account/transactions", label: "Transactions" },
  { kind: "route", path: "/account/gift", label: "Send a gift" },
  { kind: "route", path: "/account/partner", label: "Partner program" },
  { kind: "route", path: "/account/settings", label: "Settings" },
  { kind: "route", path: "/topup", label: "Top up (desktop route)" },
  { kind: "route", path: "/help", label: "Help" },
  { kind: "route", path: "/checkout-success", label: "post-payment return" },
  { kind: "route", path: "/privacy", label: "Privacy (legal)" },
  { kind: "route", path: "/terms", label: "Terms (legal)" },
  { kind: "route", path: "/oferta", label: "Oferta (legal)" },
  { kind: "route", path: "/gift/:code", label: "gift claim (needs seeded code)" },
  // TAB nodes (kind=tab) — bottom-nav.
  { kind: "tab", path: "tab:tariffs", label: "Plans" },
  { kind: "tab", path: "tab:cases", label: "Cases" },
  { kind: "tab", path: "tab:account", label: "Account" },
  { kind: "tab", path: "tab:help", label: "Help" },
  // MODAL / WIZARD states (kind=modal | wizard-step).
  { kind: "modal", path: "modal:checkout-sheet", label: "Select (plan card)" },
  { kind: "modal", path: "modal:checkout-period", label: "period pills 1/3/6/12 months" },
  { kind: "modal", path: "modal:checkout-device", label: "device counter +/−" },
  { kind: "modal", path: "modal:checkout-promo", label: "Apply (promo)" },
  { kind: "wizard-step", path: "wizard:intro", label: "Start setup" },
  { kind: "wizard-step", path: "wizard:install", label: "Install app" },
  { kind: "wizard-step", path: "wizard:next", label: "Next step" },
  { kind: "wizard-step", path: "wizard:subscribe", label: "Add subscription" },
  { kind: "wizard-step", path: "wizard:done", label: "Finish setup" },
  { kind: "modal", path: "modal:vpn-sharing", label: "Share" },
  { kind: "modal", path: "modal:qr", label: "QrModal (QR tile)" },
  { kind: "modal", path: "modal:topup", label: "TopUpModal (+ mobile)" },
];

// Monotonic status ladder — never downgrade locally before flushing (the server
// enforces the same on upsert, but we keep the posted Map honest too).
// Identical to store.UI_STATUS_RANK so local flush decisions match the server's
// monotonic merge (expected < seen < exercised < blocked < error < pass < fail).
const STATUS_RANK = {
  expected: 0, seen: 1, exercised: 2, blocked: 3, error: 4, pass: 5, fail: 6,
};
function rank(s) { return STATUS_RANK[s] ?? 0; }

// nodes: the live ledger keyed by origin|kind|path. postedNodes: last-sent status
// per key, mirroring postFindings()'s postedKeys so a kill never loses the ledger.
const nodes = new Map();
const postedNodes = new Map();
function nodeKey(origin, kind, path) { return `${origin}|${kind}|${path}`; }

// Record/upgrade a ui_node locally. Status is monotonic (a fail/error wins over
// exercised); clicks/findings accumulate as deltas.
function recordNode({ origin = "user", kind, path, label = null, status = "seen",
  clicks = 0, findings = 0, scenario = null }) {
  const key = nodeKey(origin, kind, path);
  const prev = nodes.get(key);
  if (!prev) {
    nodes.set(key, { origin, kind, path, label, status, clicks, findings, scenario });
    return;
  }
  if (rank(status) > rank(prev.status)) prev.status = status;
  prev.clicks += clicks;
  prev.findings += findings;
  if (label && !prev.label) prev.label = label;
  if (scenario && !prev.scenario) prev.scenario = scenario;
}

// Flush nodes whose status advanced OR whose clicks/findings grew since the last
// send (incremental, §2e). The server ACCUMULATES clicks/findings, so we send the
// DELTA since the last successful post (not the running total) and only advance
// the per-key watermark on a 2xx — idempotent under retry, no double/under-count.
async function postNodes() {
  const toSend = [];
  for (const [key, n] of nodes.entries()) {
    const sent = postedNodes.get(key) || { status: null, clicks: 0, findings: 0 };
    const dClicks = Math.max(0, n.clicks - sent.clicks);
    const dFindings = Math.max(0, n.findings - sent.findings);
    const advanced = sent.status == null || rank(n.status) > rank(sent.status);
    if (!advanced && dClicks === 0 && dFindings === 0) continue;
    toSend.push({ key, n, dClicks, dFindings });
  }
  if (!toSend.length) return 0;
  const batch = toSend.map(({ n, dClicks, dFindings }) => ({
    origin: n.origin, kind: n.kind, path: n.path, label: n.label,
    status: n.status, clicks: dClicks, findings: dFindings, scenario: n.scenario,
  }));
  try {
    const body = { nodes: batch };
    if (SUT_VERSION) body.sut_version = SUT_VERSION;
    const r = await fetch(`${UQ}/coverage/ui`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
      body: JSON.stringify(body),
    });
    if (r.ok) {
      // Watermark = the node's CURRENT running totals + status (not the delta).
      for (const { key, n } of toSend) {
        postedNodes.set(key, { status: n.status, clicks: n.clicks, findings: n.findings });
      }
      return batch.length;
    }
  } catch (e) {
    console.error("post nodes failed", String(e).slice(0, 120));
  }
  return 0;
}

// Safety regex (§2c, BR-011/BR-012): exploratory clicking must NEVER hit a
// destructive or real-money control. Any element whose label matches is skipped;
// mutating coverage comes ONLY from the gated scenario flows on the mock contour.
const DENY_LABEL =
  /\u0443\u0434\u0430\u043b\u0438\u0442\u044c|delete|cancel|\u043e\u0442\u043c\u0435\u043d|\u0432\u044b\u0439\u0442\u0438|sign ?out|logout|\u043e\u043f\u043b\u0430\u0442\u0438\u0442\u044c|pay\b|\u043f\u0435\u0440\u0435\u0439\u0442\u0438 \u043a \u043e\u043f\u043b\u0430\u0442\u0435|proceed to payment|\u0441\u043f\u0438\u0441\u0430\u0442\u044c \u0441 \u0431\u0430\u043b\u0430\u043d\u0441\u0430|pay from balance|\u043f\u043e\u043f\u043e\u043b\u043d\u0438\u0442\u044c|top ?up|\u0441\u043e\u0437\u0434\u0430\u0442\u044c \u0441\u0441\u044b\u043b\u043a\u0443|generate link|\u043e\u0442\u043a\u0440\u044b\u0442\u044c \u043a\u0435\u0439\u0441|open case|\u043e\u0442\u043a\u0440\u044b\u0442\u044c \u0431\u043e\u0442\u0430|open bot/i;

async function main() {
  // Resolve the build once so every ledger/finding POST is version-tied (§1c).
  await resolveSutVersion();
  const initData = buildInitData();
  // PROXY_SERVER routes the BROWSER through a SOCKS5/HTTP proxy (e.g. an ssh -D
  // tunnel via the dev host) when the SUT is only reachable from there. Node's
  // fetch to ultraQA is unaffected — findings still POST directly.
  const proxy = process.env.PROXY_SERVER ? { server: process.env.PROXY_SERVER } : undefined;
  const browser = await chromium.launch({ headless: true, proxy });
  const ctx = await browser.newContext({ viewport: { width: 420, height: 780 }, locale: "en-US" });

  // Inject the Telegram WebApp env + initData BEFORE any app script runs.
  await ctx.addInitScript((raw) => {
    const unsafe = Object.fromEntries(new URLSearchParams(raw));
    if (unsafe.user) try { unsafe.user = JSON.parse(unsafe.user); } catch {}
    const noop = () => {};
    window.Telegram = {
      WebApp: {
        initData: raw, initDataUnsafe: unsafe, version: "8.0", platform: "tdesktop",
        colorScheme: "dark", themeParams: {}, isExpanded: true,
        viewportHeight: 780, viewportStableHeight: 780,
        ready: noop, expand: noop, close: noop, onEvent: noop, offEvent: noop, sendData: noop,
        MainButton: { show: noop, hide: noop, setText: noop, onClick: noop, offClick: noop, enable: noop, disable: noop },
        BackButton: { show: noop, hide: noop, onClick: noop, offClick: noop },
        HapticFeedback: { impactOccurred: noop, notificationOccurred: noop, selectionChanged: noop },
      },
    };
    try {
      sessionStorage.setItem("__telegram__initParams",
        JSON.stringify({ tgWebAppData: raw, tgWebAppVersion: "8.0", tgWebAppPlatform: "tdesktop" }));
    } catch {}
  }, initData);

  const page = await ctx.newPage();
  const log = (m) => console.error(`[crawl] ${m}`);

  function location_of(p) {
    try { return new URL(p.url()).pathname || "/"; } catch { return "/"; }
  }
  // benign console noise a real tester would ignore (framing hints, devtools,
  // layout observers, telemetry beacons) — not app bugs.
  const BENIGN =
    /favicon|ResizeObserver|Download the React DevTools|X-Frame-Options|Content-Security-Policy|preload|net::ERR_|sourcemap|\[vite\]|sentry|analytics|gtag|Failed to load resource: the server responded with a status of 4/i;

  page.on("console", (m) => {
    if (m.type() !== "error") return;
    const t = m.text();
    if (BENIGN.test(t)) return;
    record("console-error", location_of(page), `console error: ${t}`, "warning");
  });

  // Sniff the auth header the Mini App actually sends on its own /api calls so
  // the scripted critical-path flow can replay authenticated requests with the
  // SAME credentials the SPA uses (Mini Apps typically send the Telegram
  // initData as `Authorization: tma <initData>` or `X-Telegram-Init-Data`).
  let capturedAuth = null; // { name, value }
  page.on("request", (req) => {
    if (capturedAuth || !/\/api\//.test(req.url())) return;
    const h = req.headers();
    if (h["authorization"]) capturedAuth = { name: "authorization", value: h["authorization"] };
    else if (h["x-telegram-init-data"]) capturedAuth = { name: "x-telegram-init-data", value: h["x-telegram-init-data"] };
    else if (h["x-init-data"]) capturedAuth = { name: "x-init-data", value: h["x-init-data"] };
  });
  page.on("pageerror", (e) =>
    record("ui-crash", location_of(page), `uncaught exception: ${e.message}`, "critical"),
  );
  // While probing forms with deliberately-bad input, a 4xx is the CORRECT
  // response — only a 5xx (server crash) is a bug. Outside adversarial mode a
  // 4xx on a normal action is still suspicious and worth recording.
  let adversarial = false;
  page.on("response", (res) => {
    const s = res.status();
    if (s >= 400 && /\/api\//.test(res.url())) {
      if (adversarial && s < 500) return; // expected client error on bad input
      const route = apiRoute(res.url());
      const check = s >= 500 ? "http-5xx" : "http-4xx";
      const ctx = adversarial ? " (bad-input → 5xx, no validation guard)" : " (via UI)";
      record(check, route, `${res.request().method()} ${route} → ${s}${ctx}`,
        s >= 500 ? "critical" : "warning");
    }
  });

  // Every navigation re-injects window.Telegram.WebApp (addInitScript), so a hard
  // goto to any same-origin route re-authenticates from the forged initData.
  const launchFor = (route) =>
    `${APP_URL}${route}#${new URLSearchParams({
      tgWebAppData: initData, tgWebAppVersion: "8.0", tgWebAppPlatform: "tdesktop",
    }).toString()}`;

  // Latency-tolerant (works behind a SOCKS proxy): commit fast, then wait for the
  // SPA to actually render interactive content rather than a fixed sleep.
  const GOTO_TIMEOUT = Number(process.env.GOTO_TIMEOUT || 45000);
  const SETTLE_MS = Number(process.env.SETTLE_MS || 2500);
  async function gotoRoute(route) {
    await page.goto(launchFor(route), { waitUntil: "commit", timeout: GOTO_TIMEOUT })
      .catch((e) => log(`goto ${route}: ${e.message}`));
    // wait for the app shell to hydrate (buttons/links appear), bounded
    await page.waitForSelector('button, a, [role="button"], [role="tab"]', { timeout: GOTO_TIMEOUT })
      .catch(() => {});
    await page.waitForTimeout(SETTLE_MS);
    // scroll to surface lazy content / sticky bottom-nav
    await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight)).catch(() => {});
    await page.waitForTimeout(600);
    await page.evaluate(() => window.scrollTo(0, 0)).catch(() => {});
  }

  // Same-origin route frontier (BFS over screens). The first authed load decides
  // the landing route; we then follow in-app links + path-changing clicks.
  // Seed the denominator: POST the FULL static surface as status:"expected" so we
  // can later answer "what did the crawl NOT reach on this build" (§2a).
  for (const s of SEED) {
    recordNode({ origin: "user", kind: s.kind, path: s.path, label: s.label, status: "expected" });
  }
  await postNodes().catch(() => {});

  await gotoRoute("/");
  // ── Authenticate the SPA like the Python sweep ───────────────────────────
  // The in-browser Telegram handshake does not reliably complete on every build
  // (the app can fall back to the "open in bot" landing). So mint a USER JWT
  // server-side — POST the forged initData to /auth/telegram-login — and seed it
  // into localStorage['auth_token'] (the key the SPA reads on boot, main.tsx),
  // re-injected on every navigation, then reload so each screen renders authed.
  const LOGIN_URL = `${(process.env.SUT_BASE_URL || `${APP_URL.replace(/\/$/, "")}/api`).replace(/\/$/, "")}/auth/telegram-login`;
  let userJwt = null;
  try {
    const lr = await page.evaluate(async ({ url, initData }) => {
      try {
        const resp = await fetch(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ initData }),
        });
        let payload = null; const text = await resp.text();
        try { payload = JSON.parse(text); } catch { payload = text; }
        return { status: resp.status, payload };
      } catch (e) { return { status: 0, payload: String((e && e.message) || e) }; }
    }, { url: LOGIN_URL, initData });
    if (lr.status >= 200 && lr.status < 300 && lr.payload && typeof lr.payload === "object") {
      userJwt = lr.payload.access_token || lr.payload.accessToken || lr.payload.token;
    } else {
      log(`auth: /auth/telegram-login → ${lr.status} (no token)`);
    }
  } catch (e) { log(`auth: mint failed ${String((e && e.message) || e).slice(0, 80)}`); }
  if (userJwt) {
    await ctx.addInitScript((t) => { try { localStorage.setItem("auth_token", t); } catch {} }, userJwt);
    await page.evaluate((t) => { try { localStorage.setItem("auth_token", t); } catch {} }, userJwt);
    capturedAuth = { name: "authorization", value: `Bearer ${userJwt}` };
    log("auth: minted USER jwt via /auth/telegram-login, seeded auth_token");
    await gotoRoute("/");
  } else {
    log("auth: WARNING could not mint USER jwt — crawl may be unauthenticated");
  }
  const landing = location_of(page);
  log(`loaded url=${page.url()} title="${await page.title().catch(() => "")}" landing=${landing}`);
  recordNode({ kind: "route", path: landing, status: "seen" });

  const seenRoutes = new Set([landing]);
  const frontier = [landing];
  // Force-visit every seeded app route (not just BFS-discovered links), so the
  // coverage denominator is actually exercised instead of left as 'expected'.
  // Parameterized routes (e.g. /gift/:code) need a real id — skip unless a code
  // is supplied via GIFT_CLAIM_PATH.
  for (const s of SEED) {
    if (s.kind !== "route" || s.path.includes(":") || seenRoutes.has(s.path)) continue;
    seenRoutes.add(s.path);
    frontier.push(s.path);
  }
  const sel = 'button, a, [role="button"], [role="tab"], [onclick], .btn, [class*="button"], [class*="tab"]';
  let clicks = 0;
  let routesDone = 0;
  const MAX_ROUTES = Number(process.env.MAX_ROUTES || 12);

  async function harvestLinks() {
    const hrefs = await page.$$eval("a[href]", (as) => as.map((a) => a.getAttribute("href") || ""))
      .catch(() => []);
    const here = (() => { try { return new URL(page.url()).host; } catch { return ""; } })();
    for (const h of hrefs) {
      let u;
      try { u = new URL(h, page.url()); } catch { continue; }
      // http(s) only — skip mailto:/tel:/intent: (they parse to a bogus pathname
      // like "support@example.com" and waste a goto slot / hang).
      if (!/^https?:$/.test(u.protocol)) continue;
      // SAME-ORIGIN app routes only — never wander off to chromewebstore /detail,
      // t.me, external download hosts (the old code flattened to pathname and lost
      // the host, then 404'd on our origin, burning a goto slot).
      if (here && u.host && u.host !== here) continue;
      const path = u.pathname;
      if (!path || seenRoutes.has(path)) continue;
      if (/\.(png|jpg|svg|css|js|ico|webp)$/i.test(path)) continue;
      seenRoutes.add(path);
      frontier.push(path);
    }
  }

  // Adversarial input payloads — what a real manual tester throws at a field to
  // break it: boundary, malformed, injection-shaped, oversized. A graceful 4xx +
  // visible error is GOOD; a 5xx, an uncaught console error, or a silently-eaten
  // failure is a bug (captured by the response/console listeners above).
  const PAYLOADS = [
    { v: "", note: "empty" },
    { v: "   ", note: "whitespace" },
    { v: "0", note: "zero" },
    { v: "-1", note: "negative" },
    { v: "999999999999", note: "huge-number" },
    { v: "A".repeat(2000), note: "oversized-2k" },
    { v: "B".repeat(600000), note: "oversized-600k" },
    { v: "x" + String.fromCharCode(0) + "y", note: "nul-byte" },
    { v: "'\"<script>alert(1)</script>", note: "xss/sql-shaped" },
    { v: "\u0000‮🦞", note: "null+rtl+emoji" },
  ];
  async function exerciseForms(route) {
    const inputs = await page.$$('input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]), textarea').catch(() => []);
    const usable = [];
    for (const inp of inputs) {
      try { if ((await inp.isVisible()) && (await inp.isEnabled())) usable.push(inp); } catch {}
    }
    if (!usable.length) return;
    const submitSel = 'button[type="submit"], form button, [class*="submit"], button';
    adversarial = true;
    try {
    for (const p of PAYLOADS) {
      let filled = 0;
      for (const inp of usable.slice(0, 3)) {
        try {
          await inp.fill("", { timeout: 1200 }).catch(() => {});
          await inp.fill(p.v, { timeout: 1500 });
          filled++;
        } catch {}
      }
      if (!filled) continue;
      const before = location_of(page);
      try {
        const btn = await page.$(submitSel);
        if (btn && (await btn.isEnabled())) {
          await btn.click({ timeout: 2000 });
          await page.waitForTimeout(900);
          // a submit that navigates away ate our context — re-anchor for the next payload
          if (location_of(page) !== before) await gotoRoute(route);
        }
      } catch {}
    }
    } finally { adversarial = false; }
  }

  // ── Scripted critical-path flow (money / gift / referral) ────────────────
  // After the exploratory BFS, run a deterministic value-flow check as a real
  // user would: quote a price, buy, and assert the CHARGE matches the QUOTE and
  // the granted expiry matches what was purchased; redeem a gift/promo once and
  // assert it credits exactly once; read the referral state and assert it is
  // self-consistent. Gated OFF by default (CRITICAL_PATH_FLOW) and read-mostly:
  // the only mutations are the documented mock-backed dev endpoints, fired at
  // most once each. Ground-truth bug this targets: /vpn/price quotes finalPrice
  // 107 but POST /vpn/purchase (EXTENSION, periodMonths=1) debits 150 and grants
  // a ~4-month expiry — a quote↔charge contradiction + wrong-expiry.
  const FLOW_ON = /^(1|true|yes|on)$/i.test(process.env.CRITICAL_PATH_FLOW || "");
  const API_BASE = (process.env.SUT_BASE_URL ||
    `${APP_URL.replace(/\/$/, "")}/api`).replace(/\/$/, "");

  // Replay an authenticated /api request from INSIDE the page so it inherits the
  // SPA's origin + the captured Mini-App auth header. Returns {status, json|text}.
  async function apiCall(method, path, body) {
    const auth = capturedAuth || { name: "authorization", value: `tma ${initData}` };
    return await page.evaluate(
      async ({ base, method, path, body, auth }) => {
        const url = path.startsWith("http") ? path : `${base}${path}`;
        const headers = { "content-type": "application/json", [auth.name]: auth.value };
        try {
          const r = await fetch(url, {
            method,
            headers,
            body: body == null ? undefined : JSON.stringify(body),
            credentials: "include",
          });
          let payload = null;
          const text = await r.text();
          try { payload = JSON.parse(text); } catch { payload = text; }
          return { status: r.status, payload };
        } catch (e) {
          return { status: 0, payload: String(e && e.message || e) };
        }
      },
      { base: API_BASE, method, path, body, auth },
    ).catch((e) => ({ status: 0, payload: String(e && e.message || e) }));
  }
  // Pull a numeric field by any of several candidate key names (APIs disagree on
  // casing/naming: finalPrice vs final_price vs amount vs total).
  function pickNum(obj, keys) {
    if (!obj || typeof obj !== "object") return null;
    for (const k of keys) {
      const v = obj[k];
      if (typeof v === "number" && Number.isFinite(v)) return v;
      if (typeof v === "string" && v.trim() !== "" && Number.isFinite(Number(v))) return Number(v);
    }
    return null;
  }
  function pickDate(obj, keys) {
    if (!obj || typeof obj !== "object") return null;
    for (const k of keys) {
      const v = obj[k];
      if (typeof v === "string" && v) { const t = Date.parse(v); if (!Number.isNaN(t)) return t; }
      if (typeof v === "number" && v > 0) return v > 1e12 ? v : v * 1000;
    }
    return null;
  }
  // Walk one level of nesting so {data:{...}} / {result:{...}} envelopes resolve.
  function unwrap(p) {
    if (p && typeof p === "object" && !Array.isArray(p)) {
      for (const k of ["data", "result", "payload", "body"]) {
        if (p[k] && typeof p[k] === "object") return p[k];
      }
    }
    return p;
  }

  async function criticalPathFlow() {
    if (!FLOW_ON) { log("critical-path flow disabled (set CRITICAL_PATH_FLOW=1)"); return; }
    log(`critical-path flow: api=${API_BASE} auth=${capturedAuth ? capturedAuth.name : "tma-fallback"}`);
    adversarial = false; // these are LEGITIMATE requests — a 5xx is a real bug

    // (1) money flow — quote vs charge + granted expiry --------------------------
    try {
      const me0 = unwrap((await apiCall("GET", "/user/me")).payload);
      const balBefore = pickNum(me0, ["balance", "credits", "amount", "wallet"]);

      const quoteReq = { type: "EXTENSION", periodMonths: 1, period: 1, months: 1 };
      const q = await apiCall("POST", "/vpn/price", quoteReq);
      let quote = q.status >= 200 && q.status < 300 ? unwrap(q.payload) : null;
      if (!quote) { // some builds expose price via GET
        const q2 = await apiCall("GET", "/vpn/price?type=EXTENSION&periodMonths=1");
        if (q2.status >= 200 && q2.status < 300) quote = unwrap(q2.payload);
      }
      const quoted = pickNum(quote, ["finalPrice", "final_price", "price", "total", "amount", "cost"]);

      const buyReq = { type: "EXTENSION", periodMonths: 1, period: 1, months: 1, confirm: true };
      const buy = await apiCall("POST", "/vpn/purchase", buyReq);
      const bought = unwrap(buy.payload);

      if (buy.status >= 500) {
        record("http-5xx", "/vpn/purchase",
          `POST /vpn/purchase (EXTENSION, 1mo) → ${buy.status} ${JSON.stringify(bought).slice(0, 80)}`,
          "critical");
      } else if (buy.status >= 200 && buy.status < 300) {
        // charged amount: prefer the purchase response, else infer from balance delta
        let charged = pickNum(bought, ["charged", "debited", "paid", "amount", "finalPrice", "price", "total"]);
        if (charged == null && balBefore != null) {
          const me1 = unwrap((await apiCall("GET", "/user/me")).payload);
          const balAfter = pickNum(me1, ["balance", "credits", "amount", "wallet"]);
          if (balAfter != null) charged = balBefore - balAfter;
        }
        if (quoted != null && charged != null && Math.abs(quoted - charged) > 0.01) {
          // self-contained quote↔charge contradiction (verifier RULE V2 confirms it)
          record("wrong-value", "/vpn/purchase",
            `price/charge mismatch: /vpn/price quoted ${quoted} but /vpn/purchase charged ${charged} (expected ${quoted} got ${charged})`,
            "critical");
        }
        // granted expiry vs purchased period: 1 month ≈ 28–35 days; flag ≥2× over.
        const granted = pickDate(bought, ["expiresAt", "expires_at", "expiry", "validUntil", "valid_until", "expireDate", "endDate"]);
        if (granted != null) {
          const days = (granted - Date.now()) / 86400000;
          if (days > 62) {
            record("wrong-value", "/vpn/purchase",
              `expiry mismatch: purchased 1 month (EXTENSION) but granted expiry is ~${Math.round(days)} days out (expected ~30 got ~${Math.round(days)})`,
              "critical");
          }
        }
      } else if (buy.status >= 400 && buy.status !== 402) {
        record("http-4xx", "/vpn/purchase",
          `POST /vpn/purchase (EXTENSION, 1mo) → ${buy.status} (via critical-path flow)`, "warning");
      }
    } catch (e) { log(`money flow: ${String(e && e.message || e).slice(0, 90)}`); }

    // (2) gift / promo redemption — applied EXACTLY ONCE -------------------------
    const giftCode = process.env.GIFT_CODE || "";
    const promoCode = process.env.PROMO_CODE || "";
    for (const [kind, code, paths] of [
      ["gift", giftCode, ["/gift/redeem", "/gifts/redeem", "/user/gift/redeem"]],
      ["promo", promoCode, ["/promo/activate", "/promo/apply", "/user/promo"]],
    ]) {
      if (!code) continue;
      try {
        const me0 = unwrap((await apiCall("GET", "/user/me")).payload);
        const before = pickNum(me0, ["balance", "credits", "amount", "wallet"]);
        const r1 = await apiCall("POST", paths[0], { code });
        if (r1.status >= 500) {
          record("http-5xx", paths[0], `POST ${paths[0]} (${kind}) → ${r1.status}`, "critical");
          continue;
        }
        // re-redeem the SAME code: a correct backend refuses (4xx/409) the 2nd time.
        const r2 = await apiCall("POST", paths[0], { code });
        const me1 = unwrap((await apiCall("GET", "/user/me")).payload);
        const after = pickNum(me1, ["balance", "credits", "amount", "wallet"]);
        if (r1.status >= 200 && r1.status < 300 && r2.status >= 200 && r2.status < 300) {
          record("double-spend", paths[0],
            `${kind} code redeemed TWICE: repeated POST ${paths[0]} with the same code both returned 2xx (should refuse on 2nd redemption)`,
            "critical");
        }
        // a single redeem that credited more than once (delta is a multiple) is also a bug
        if (before != null && after != null) {
          const delta = after - before;
          const unit = pickNum(unwrap(r1.payload), ["amount", "credit", "value", "bonus"]);
          if (unit != null && unit > 0 && delta > unit * 1.5) {
            record("double-spend", paths[0],
              `${kind} credit applied more than once: balance delta ${delta} vs single credit ${unit} (expected ${unit} got ${delta})`,
              "critical");
          }
        }
      } catch (e) { log(`${kind} flow: ${String(e && e.message || e).slice(0, 90)}`); }
    }

    // (3) referral — read-only self-consistency ---------------------------------
    try {
      const ref = await apiCall("GET", "/user/referral");
      if (ref.status >= 500) {
        record("http-5xx", "/user/referral", `GET /user/referral → ${ref.status}`, "critical");
      } else if (ref.status >= 200 && ref.status < 300) {
        const r = unwrap(ref.payload);
        const count = pickNum(r, ["referralsCount", "invitedCount", "count", "total", "referrals"]);
        const earned = pickNum(r, ["earned", "reward", "bonus", "earnedTotal", "totalEarned"]);
        // earnings without any referral = unearned credit (value bug)
        if (count != null && earned != null && count <= 0 && earned > 0) {
          record("wrong-value", "/user/referral",
            `referral reward present with no referrals: count ${count} but earned ${earned} (expected 0 got ${earned})`,
            "warning");
        }
      }
    } catch (e) { log(`referral flow: ${String(e && e.message || e).slice(0, 90)}`); }

    await postFindings().catch(() => {});
  }

  // Click the first VISIBLE, ENABLED button/link whose text matches `re`. Returns
  // the matched label or null. Text-based (resilient to hashed CSS-module class
  // names + i18n) — the wizard's labels are stable, its class names are not.
  async function clickByText(re, { timeout = 3000 } = {}) {
    const handles = await page.$$('button, a, [role="button"], [role="tab"]').catch(() => []);
    for (const h of handles) {
      try {
        if (!(await h.isVisible()) || !(await h.isEnabled())) continue;
        const label = ((await h.innerText().catch(() => "")) ||
          (await h.getAttribute("aria-label")) || "").trim();
        if (label && re.test(label)) { await h.click({ timeout }); return label.slice(0, 48); }
      } catch { /* detached during transition */ }
    }
    return null;
  }

  // After a same-route click, detect whether an overlay (modal/dialog/sheet)
  // appeared and record it as a DISTINCT ui_node — tab/modal states are tracked
  // separately from pathname changes (a modal never changes the URL). We map the
  // triggering label to a seeded modal key where we can, else a generic key.
  async function trackOverlay(route, label) {
    const overlay = await page.evaluate(() =>
      !!document.querySelector('[role="dialog"], [aria-modal="true"], [class*="modal" i], [class*="sheet" i], [class*="drawer" i]'),
    ).catch(() => false);
    if (!overlay) return;
    const l = label.toLowerCase();
    let key = null;
    if (/\u0432\u044b\u0431\u0440\u0430\u0442\u044c|select/.test(l)) key = "modal:checkout-sheet";
    else if (/\u043f\u043e\u0434\u0435\u043b\u0438\u0442|share/.test(l)) key = "modal:vpn-sharing";
    else if (/qr/.test(l)) key = "modal:qr";
    else if (/\u043f\u0440\u0438\u043c\u0435\u043d\u0438\u0442\u044c|apply|\u043f\u0440\u043e\u043c\u043e\u043a\u043e\u0434|promo/.test(l)) key = "modal:checkout-promo";
    else if (/\u043c\u0435\u0441|month|\u043f\u0435\u0440\u0438\u043e\u0434|period/.test(l)) key = "modal:checkout-period";
    else if (/\+|−|-|\u0443\u0441\u0442\u0440\u043e\u0439\u0441\u0442\u0432|device|counter/.test(l)) key = "modal:checkout-device";
    // Only record a KNOWN seeded modal — never a generic `modal:route#label`, which
    // pollutes the ledger with legal-page mailto/@support links that happen to sit
    // behind a cookie/consent overlay (the real modals are driven by exerciseModals).
    if (key) recordNode({ kind: "modal", path: key, label, status: "exercised", clicks: 1 });
    // Close it so the next exploratory click starts from a clean screen.
    await page.keyboard.press("Escape").catch(() => {});
    await page.waitForTimeout(300);
  }

  // WIZARD walkthrough — the in-app SetupWizard that connects a user via the
  // branded apps. The crawler's global listeners already record any console
  // error / pageerror / api-5xx that fires WHILE we drive it, so this mostly
  // needs to OPEN the wizard and step through; it also asserts the "add
  // subscription" action is reachable+enabled (disabled iff peerKey is empty →
  // the user cannot connect). Text/role-based + best-effort: if the entry button
  // isn't found we just log (no finding) to avoid selector-drift false positives.
  const WIZARD_FLOW = !/^(0|false|no|off)$/i.test(process.env.WIZARD_FLOW || "1");
  async function wizardFlow() {
    if (!WIZARD_FLOW) { log("wizard flow disabled (WIZARD_FLOW=0)"); return; }
    adversarial = false; // legitimate user actions — a 5xx here is a real bug
    const before = findings.size;
    // Reach the subscriptions screen, then open the wizard from a sub card.
    let opened = null;
    for (const r of ["/account/subscriptions", "/subscriptions", "/account", "/"]) {
      await gotoRoute(r);
      opened = await clickByText(/^(connect|\u043f\u043e\u0434\u043a\u043b\u044e\u0447|setup|\u043d\u0430\u0441\u0442\u0440\u043e)/i).catch(() => null);
      if (opened) break;
    }
    if (!opened) { log("wizard: entry (Connect) not found — skipping"); return; }
    log(`wizard: opened via "${opened}"`);
    recordNode({ kind: "wizard-step", path: "wizard:intro", status: "exercised", clicks: 1 });
    await page.waitForTimeout(1500);

    // Explicit error state the wizard renders when /vpn/setup fails.
    const errText = await page.evaluate(() => document.body.innerText || "").catch(() => "");
    if (/something went wrong|\u0447\u0442\u043e-\u0442\u043e \u043f\u043e\u0448\u043b\u043e \u043d\u0435 \u0442\u0430\u043a|\u043f\u0440\u043e\u0438\u0437\u043e\u0448\u043b\u0430 \u043e\u0448\u0438\u0431\u043a\u0430|retry|\u043f\u043e\u0432\u0442\u043e\u0440\u0438\u0442\u044c/i.test(errText)) {
      record("wizard-error", "/vpn/setup/:id",
        "SetupWizard shows an error state (config load failed) instead of connect steps", "critical");
    }

    // Step through: this-device → install → next → subscribe. Each click lets the
    // global console/api listeners observe the step. Bounded to a few clicks.
    for (const [re, step] of [
      [/this device|\u043d\u0430 \u044d\u0442\u043e\u043c \u0443\u0441\u0442\u0440\u043e\u0439\u0441\u0442\u0432\u0435|\u043d\u0430\u0447\u0430\u0442\u044c|start/i, "wizard:intro"],
      [/install|\u0443\u0441\u0442\u0430\u043d\u043e\u0432/i, "wizard:install"],
      [/next|\u0434\u0430\u043b\u0435\u0435|\u043f\u0440\u043e\u0434\u043e\u043b\u0436|continue|\u0441\u043b\u0435\u0434\u0443\u044e\u0449|\u0448\u0430\u0433/i, "wizard:next"],
    ]) {
      const hit = await clickByText(re).catch(() => null);
      if (hit) recordNode({ kind: "wizard-step", path: step, status: "exercised", clicks: 1 });
      await page.waitForTimeout(900);
    }

    // On the subscribe step the primary action must be ENABLED (peerKey present);
    // a disabled "Add subscription" means the wizard cannot connect the user.
    // Settle first so an async /vpn/setup load isn't mistaken for "no config".
    // Severity WARNING (not critical): the crawler's testapp user may simply lack
    // a provisioned config (test-data), so the verifier — which reads whether
    // /vpn/setup returned a peerKey in the logs — makes the final call.
    await page.waitForTimeout(2500);
    const addDisabled = await page.evaluate(() => {
      const els = [...document.querySelectorAll('button, [role="button"]')];
      const m = els.find((e) => /add subscription|\u0434\u043e\u0431\u0430\u0432\u0438\u0442\u044c \u043f\u043e\u0434\u043f\u0438\u0441\u043a|\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0438\u0442\u044c/i.test(e.innerText || ""));
      if (!m) return null;
      return m.disabled === true || m.getAttribute("aria-disabled") === "true" ||
        m.className.toLowerCase().includes("disabled");
    }).catch(() => null);
    if (addDisabled === true) {
      record("wizard-no-config", "/vpn/setup/:id",
        "SetupWizard 'Add subscription' stayed disabled (empty peerKey?) — user could "
        + "not connect via the branded app; verify /vpn/setup returned a peerKey", "warning");
    }
    const sub = await clickByText(/add subscription|\u0434\u043e\u0431\u0430\u0432\u0438\u0442\u044c \u043f\u043e\u0434\u043f\u0438\u0441\u043a|\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0438\u0442\u044c/i).catch(() => null);
    if (sub) recordNode({ kind: "wizard-step", path: "wizard:subscribe", status: "exercised", clicks: 1 });
    await page.waitForTimeout(900);
    const fin = await clickByText(/finish|\u0433\u043e\u0442\u043e\u0432|\u0437\u0430\u0432\u0435\u0440\u0448|done/i).catch(() => null);
    if (fin) recordNode({ kind: "wizard-step", path: "wizard:done", status: "exercised", clicks: 1 });

    log(`wizard: flow done, new findings=${findings.size - before}`);
    await postFindings().catch(() => {});
    await postNodes().catch(() => {});
  }

  // Explicitly open each SEEDED modal from its real entry control and record it
  // under its seeded key — don't rely on incidental trackOverlay. Read-only: open,
  // confirm an overlay rendered, record, Escape. Never click the modal's Pay/submit
  // (those are DENY-listed); the share/qr modals need a provisioned sub, so this
  // runs AFTER the scenarios (buy-new provisions one).
  async function exerciseModals() {
    adversarial = false;
    const overlayPresent = () => page.evaluate(() =>
      !!document.querySelector('[role="dialog"], [aria-modal="true"], [class*="modal" i], [class*="sheet" i], [class*="drawer" i]'),
    ).catch(() => false);
    const closeOverlay = async () => { await page.keyboard.press("Escape").catch(() => {}); await page.waitForTimeout(400); };
    // Broad click: many openers are clickable CARDS / icon buttons, not <button> with
    // text (clickByText misses those). Scan a wide selector, match innerText OR
    // aria-label OR title, click the first visible hit.
    const broadClick = async (re) => {
      const els = await page.$$('button, a, [role="button"], [role="tab"], [onclick], [class*="card" i], [class*="plan" i], [class*="tariff" i], [class*="btn" i], [class*="share" i], [class*="qr" i]').catch(() => []);
      for (const h of els) {
        try {
          if (!(await h.isVisible())) continue;
          const label = ((await h.innerText().catch(() => "")) || (await h.getAttribute("aria-label")) || (await h.getAttribute("title")) || "").trim();
          if (label && re.test(label)) { await h.click({ timeout: 2500 }).catch(() => {}); return label.slice(0, 48); }
        } catch { /* detached */ }
      }
      return null;
    };
    // Click the Nth plan/tariff card outright (the whole card opens checkout).
    const clickFirstCard = async () => {
      const cards = await page.$$('[class*="card" i], [class*="plan" i], [class*="tariff" i]').catch(() => []);
      for (const c of cards) {
        try { if (await c.isVisible()) { await c.click({ timeout: 2500 }).catch(() => {}); return true; } } catch { /* */ }
      }
      return false;
    };

    // Checkout sheet + its in-sheet sub-controls (period / device / promo). The
    // opener is a plan card → try the labelled button, then fall back to the card.
    try {
      await gotoRoute("/tariffs");
      let opener = await broadClick(/^(\u0432\u044b\u0431\u0440\u0430\u0442\u044c|select|\u043a\u0443\u043f\u0438\u0442\u044c|\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0438\u0442\u044c|\u043e\u0444\u043e\u0440\u043c\u0438\u0442\u044c|\u0432\u044b\u0431\u0440\u0430\u0442\u044c \u0442\u0430\u0440\u0438\u0444)/i).catch(() => null);
      await page.waitForTimeout(1300);
      if (!(await overlayPresent())) { await clickFirstCard(); await page.waitForTimeout(1300); opener = opener || "plan card"; }
      if (await overlayPresent()) {
        recordNode({ kind: "modal", path: "modal:checkout-sheet", label: opener || "checkout", status: "exercised", clicks: 1 });
        const has = await page.evaluate(() => {
          const t = (document.body.innerText || "").toLowerCase();
          return { period: /\u043c\u0435\u0441|month|\u043f\u0435\u0440\u0438\u043e\u0434|period/.test(t),
            device: /\u0443\u0441\u0442\u0440\u043e\u0439\u0441\u0442\u0432|device|\u0434\u0435\u0432\u0430\u0439\u0441/.test(t),
            promo: /\u043f\u0440\u043e\u043c\u043e\u043a\u043e\u0434|promo|\u043f\u0440\u0438\u043c\u0435\u043d\u0438\u0442\u044c|apply/.test(t) };
        }).catch(() => ({}));
        if (has.period) recordNode({ kind: "modal", path: "modal:checkout-period", status: "exercised", clicks: 1 });
        if (has.device) recordNode({ kind: "modal", path: "modal:checkout-device", status: "exercised", clicks: 1 });
        if (has.promo) recordNode({ kind: "modal", path: "modal:checkout-promo", status: "exercised", clicks: 1 });
        await closeOverlay();
      }
    } catch (e) { log(`modals checkout: ${String((e && e.message) || e).slice(0, 70)}`); }

    // Top-up modal (from /account → the "+" opener; the "Top up" submit is denied).
    try {
      await gotoRoute("/account");
      await broadClick(/^\+$|\u043f\u043e\u043f\u043e\u043b\u043d\u0438\u0442\u044c|top ?up|\u0434\u043e\u0431\u0430\u0432\u0438\u0442\u044c \u0441\u0440\u0435\u0434\u0441\u0442\u0432/i).catch(() => null);
      await page.waitForTimeout(1000);
      if (await overlayPresent()) { recordNode({ kind: "modal", path: "modal:topup", label: "top-up", status: "exercised", clicks: 1 }); await closeOverlay(); }
    } catch (e) { log(`modals topup: ${String((e && e.message) || e).slice(0, 70)}`); }

    // Share + QR (from a subscription card — needs a provisioned sub).
    for (const [re, key] of [[/\u043f\u043e\u0434\u0435\u043b\u0438\u0442|share/i, "modal:vpn-sharing"], [/qr/i, "modal:qr"]]) {
      try {
        await gotoRoute("/account/subscriptions");
        await page.waitForTimeout(1200);
        const hit = await broadClick(re).catch(() => null);
        await page.waitForTimeout(1000);
        if (hit && await overlayPresent()) { recordNode({ kind: "modal", path: key, label: hit, status: "exercised", clicks: 1 }); await closeOverlay(); }
      } catch (e) { log(`modals ${key}: ${String((e && e.message) || e).slice(0, 70)}`); }
    }
    await postNodes().catch(() => {});
  }

  // ── Scenario library (the "all 22 user journeys" requirement, §2b) ──────────
  // Each scenario records ONE kind:"scenario" ui_node: exercised when its steps
  // ran, pass/fail on its assertion, blocked when preconditions aren't met (NOT a
  // fail). Non-mutating scenarios run ALWAYS (navigate+observe; the global
  // console/api/pageerror listeners catch errors). Mutating scenarios run ONLY
  // under SCENARIO_FLOWS (the mock-dev contour) and drive the backend via the
  // in-page authed apiCall() replay — never by clicking the real Pay button.
  const SCENARIO_FLOWS = /^(1|true|yes|on)$/i.test(process.env.SCENARIO_FLOWS || "")
    || FLOW_ON; // CRITICAL_PATH_FLOW also enables mutating scenarios.

  // A scenario step helper: navigate, settle, and report whether the screen
  // raised a console/api error WHILE we were on it (delta on the findings map).
  async function observe(route, assertFn) {
    const before = findings.size;
    try {
      await gotoRoute(route);
      await page.waitForTimeout(800);
    } catch (e) {
      // a navigation race / context-destroyed (esp. when the SPA redirects) is not
      // a scenario failure — report it softly so runScenarios doesn't mark `error`.
      return { newFindings: findings.size - before, ok: false, note: `nav: ${String((e && e.message) || e).slice(0, 60)}` };
    }
    let ok = true, note = "";
    if (assertFn) {
      try { const r = await assertFn(); if (r && r.ok === false) { ok = false; note = r.note || ""; } }
      catch (e) { ok = false; note = String(e && e.message || e).slice(0, 90); }
    }
    return { newFindings: findings.size - before, ok, note };
  }
  // Small 2xx helper for the mutating replays.
  const ok2xx = (r) => r && r.status >= 200 && r.status < 300;

  // The 22 journeys. `mutating` ones are skipped (recorded blocked) when the gate
  // is off. `run()` returns {status, note}: status ∈ pass|fail|exercised|blocked.
  const SCENARIOS = [
    // ── Non-mutating (always) — browse / read / observe ──────────────────────
    { name: "browse-tariffs", mutating: false, run: async () => {
      const o = await observe("/tariffs");
      return { status: o.newFindings ? "fail" : "pass", note: `tariffs +${o.newFindings} findings` };
    } },
    { name: "browse-cases", mutating: false, run: async () => {
      const o = await observe("/cases");
      return { status: o.newFindings ? "fail" : "pass", note: `cases +${o.newFindings}` };
    } },
    { name: "view-account", mutating: false, run: async () => {
      const o = await observe("/account");
      return { status: o.newFindings ? "fail" : "pass", note: `account +${o.newFindings}` };
    } },
    { name: "view-subscriptions", mutating: false, run: async () => {
      const o = await observe("/account/subscriptions");
      return { status: o.newFindings ? "fail" : "pass", note: `subs +${o.newFindings}` };
    } },
    { name: "view-transactions", mutating: false, run: async () => {
      const o = await observe("/account/transactions");
      return { status: o.newFindings ? "fail" : "pass", note: `tx +${o.newFindings}` };
    } },
    { name: "open-settings", mutating: false, run: async () => {
      const o = await observe("/account/settings");
      return { status: o.newFindings ? "fail" : "pass", note: `settings +${o.newFindings}` };
    } },
    { name: "view-help-faq", mutating: false, run: async () => {
      const o = await observe("/help");
      return { status: o.newFindings ? "fail" : "pass", note: `help +${o.newFindings}` };
    } },
    { name: "view-partner-program", mutating: false, run: async () => {
      const o = await observe("/account/partner");
      return { status: o.newFindings ? "fail" : "pass", note: `partner +${o.newFindings}` };
    } },
    { name: "switch-language", mutating: false, run: async () => {
      await gotoRoute("/account/settings");
      const before = findings.size;
      const hit = await clickByText(/english|\u0440\u0443\u0441\u0441\u043a|\u044f\u0437\u044b\u043a|language|en\b|ru\b/i).catch(() => null);
      await page.waitForTimeout(800);
      if (!hit) return { status: "blocked", note: "no language toggle found" };
      return { status: findings.size > before ? "fail" : "pass", note: `lang via "${hit}"` };
    } },
    { name: "copy-referral-link", mutating: false, run: async () => {
      const o = await observe("/bonus");
      // read referral state via the SPA's own auth — self-consistency only.
      const ref = await apiCall("GET", "/referral/info");
      if (ref.status >= 500) return { status: "fail", note: `GET /referral/info → ${ref.status}` };
      const link = await page.evaluate(() =>
        !!document.querySelector('[class*="referral" i], [data-testid*="referral" i]') ||
        /\u0440\u0435\u0444\u0435\u0440\u0430\u043b|referral|invite|\u043f\u0440\u0438\u0433\u043b\u0430/i.test(document.body.innerText || "")).catch(() => false);
      if (!link) return { status: "blocked", note: "no referral surface" };
      return { status: o.newFindings ? "fail" : "pass", note: "referral surface present" };
    } },
    { name: "setup-wizard-walkthrough", mutating: false, run: async () => {
      // The real wizard coverage is the wizard-step nodes recorded by wizardFlow(),
      // which runs right after this scenario pass (it needs the sub that buy-new
      // provisions). This node is just the journey marker.
      return { status: "exercised", note: "wizard driven by wizardFlow()" };
    } },
    { name: "open-account-gift", mutating: false, run: async () => {
      const o = await observe("/account/gift");
      return { status: o.newFindings ? "fail" : "pass", note: `gift page +${o.newFindings}` };
    } },
    { name: "view-checkout-success", mutating: false, run: async () => {
      const o = await observe("/checkout-success");
      return { status: o.newFindings ? "fail" : "pass", note: `success +${o.newFindings}` };
    } },
    { name: "view-legal", mutating: false, run: async () => {
      let bad = 0;
      for (const r of ["/privacy", "/terms", "/oferta"]) { const o = await observe(r); bad += o.newFindings; }
      return { status: bad ? "fail" : "pass", note: `legal +${bad}` };
    } },

    // ── Mutating (gated; in-page authed apiCall replay, NOT real Pay) ─────────
    { name: "buy-new-from-balance", mutating: true, run: async () => {
      // Real shape (frontend App.tsx): POST vpn/purchase {serverId, planId, periodMonths, devices};
      // GET vpn/price?tariff=&periodMonths=&devices=. Provisioning a sub here also
      // unblocks the wizard + share/qr modals that run after this scenario.
      const servers = unwrap((await apiCall("GET", "/vpn/servers")).payload);
      const serverId = (Array.isArray(servers) ? servers[0]
        : (servers && (servers.servers || servers.items || [])[0]))?.id;
      const tariffs = unwrap((await apiCall("GET", "/vpn/tariffs")).payload);
      const plan = Array.isArray(tariffs) ? tariffs[0]
        : (tariffs && (tariffs.tariffs || tariffs.items || tariffs.plans || [])[0]);
      const planId = plan && (plan.id || plan.planId || plan.tariffId);
      if (!serverId || !planId) return { status: "blocked", note: "no server/plan to buy" };
      const me0 = unwrap((await apiCall("GET", "/user/me")).payload);
      const bal = pickNum(me0, ["balance", "credits", "amount", "wallet"]);
      const q = await apiCall("GET", `/vpn/price?tariff=${encodeURIComponent(planId)}&periodMonths=1&devices=1`);
      const quoted = pickNum(unwrap(q.payload), ["finalPrice", "final_price", "price", "total", "amount"]);
      const buy = await apiCall("POST", "/vpn/purchase", { serverId, planId, periodMonths: 1, devices: 1 });
      if (buy.status >= 500) return { status: "fail", note: `purchase → ${buy.status}` };
      if (!ok2xx(buy)) return { status: "blocked", note: `purchase → ${buy.status}` };
      let charged = null;
      if (bal != null) {
        const me1 = unwrap((await apiCall("GET", "/user/me")).payload);
        const a = pickNum(me1, ["balance", "credits", "amount", "wallet"]);
        if (a != null) charged = bal - a;
      }
      if (quoted != null && charged != null && Math.abs(quoted - charged) > 0.01) {
        record("wrong-value", "/vpn/purchase",
          `buy-new charge mismatch: quoted ${quoted} charged ${charged} (expected ${quoted} got ${charged})`, "critical");
        return { status: "fail", note: `charge ${charged} != quote ${quoted}` };
      }
      return { status: "pass", note: `bought plan ${planId}, charged ${charged ?? "?"}` };
    } },
    { name: "renew-change-from-balance", mutating: true, run: async () => {
      // Real shape: POST vpn/renew/:configId. Needs an existing config (buy-new above
      // provisions one when run first).
      const cfgs = unwrap((await apiCall("GET", "/vpn/my-configs")).payload);
      const cfg = Array.isArray(cfgs) ? cfgs[0]
        : (cfgs && (cfgs.configs || cfgs.items || [])[0]);
      const cfgId = cfg && (cfg.id || cfg.configId || cfg.uuid);
      if (!cfgId) return { status: "blocked", note: "no active config to renew" };
      const r = await apiCall("POST", `/vpn/renew/${encodeURIComponent(cfgId)}`, { periodMonths: 1, devices: 1 });
      if (r.status >= 500) return { status: "fail", note: `renew → ${r.status}` };
      if (!ok2xx(r)) return { status: "blocked", note: `renew → ${r.status}` };
      return { status: "pass", note: `renewed ${cfgId}` };
    } },
    { name: "topup-balance", mutating: true, run: async () => {
      // Real endpoint (frontend SubscriptionCard/usePayment): POST billing/topup.
      const amount = 100;
      const r = await apiCall("POST", "/billing/topup", { amount, method: "yookassa" });
      if (r.status >= 500) return { status: "fail", note: `topup → ${r.status}` };
      if (!ok2xx(r)) return { status: "blocked", note: `topup → ${r.status}` };
      // mock contour: a topup intent must echo the requested amount, not multiply it.
      const echoed = pickNum(unwrap(r.payload), ["amount", "value", "total", "sum"]);
      if (echoed != null && Math.abs(echoed - amount) > 0.01)
        return { status: "fail", note: `topup echoed ${echoed} != ${amount}` };
      return { status: "pass", note: `topup intent ${echoed ?? amount}` };
    } },
    { name: "promo-activate", mutating: true, run: async () => {
      const code = process.env.PROMO_CODE || "";
      if (!code) return { status: "blocked", note: "no PROMO_CODE seeded" };
      const me0 = unwrap((await apiCall("GET", "/user/me")).payload);
      const before = pickNum(me0, ["balance", "credits", "amount", "wallet"]);
      const r1 = await apiCall("POST", "/promo/activate", { code });
      if (r1.status >= 500) return { status: "fail", note: `promo → ${r1.status}` };
      if (!ok2xx(r1)) return { status: "blocked", note: `promo → ${r1.status}` };
      const r2 = await apiCall("POST", "/promo/activate", { code });
      if (ok2xx(r2)) {
        record("double-spend", "/promo/activate",
          `promo code activated TWICE: repeated POST with same code both 2xx`, "critical");
        return { status: "fail", note: "promo double-activated" };
      }
      const me1 = unwrap((await apiCall("GET", "/user/me")).payload);
      const after = pickNum(me1, ["balance", "credits", "amount", "wallet"]);
      return { status: "pass", note: `promo credited once (${before}→${after})` };
    } },
    { name: "gift-create-and-claim", mutating: true, run: async () => {
      // Real shape (frontend GiftScreen): POST user/gift-link {amount}; claim is
      // POST user/claim-gift/:code. Claiming your OWN gift is normally refused — we
      // assert create works and the claim does not silently 5xx.
      const create = await apiCall("POST", "/user/gift-link", { amount: 50 });
      if (create.status >= 500) return { status: "fail", note: `gift create → ${create.status}` };
      if (!ok2xx(create)) return { status: "blocked", note: `gift create → ${create.status}` };
      const c = unwrap(create.payload);
      const code = (c && (c.code || c.giftCode || c.token
        || (typeof c.link === "string" && c.link.split("/").filter(Boolean).pop()))) || "";
      if (!code) return { status: "exercised", note: "gift link created (no code echoed)" };
      const claim = await apiCall("POST", `/user/claim-gift/${encodeURIComponent(code)}`, {});
      if (claim.status >= 500) return { status: "fail", note: `claim → ${claim.status}` };
      return { status: "pass", note: `gift created; claim → ${claim.status}` };
    } },
    { name: "open-case", mutating: true, run: async () => {
      // open a loot case via the API (the UI "Open case" button is DENY-listed).
      // Real shape (frontend useCases): POST inventory/cases/:caseId/open.
      const list = await apiCall("GET", "/inventory/cases");
      if (list.status >= 500) return { status: "fail", note: `cases → ${list.status}` };
      if (!ok2xx(list)) return { status: "blocked", note: `no cases (${list.status})` };
      const arr = unwrap(list.payload);
      const pool = Array.isArray(arr) ? arr
        : (arr && (arr.cases || arr.items || arr.friendCases || [])) || [];
      const first = Array.isArray(pool) ? pool.find((c) => c && (c.available || c.canOpen || c.isOpenable !== false)) || pool[0] : null;
      const id = first && (first.id || first.caseId || first.key);
      if (!id) return { status: "blocked", note: "no openable case" };
      const open = await apiCall("POST", `/inventory/cases/${encodeURIComponent(id)}/open`, {});
      if (open.status >= 500) return { status: "fail", note: `case open → ${open.status}` };
      if (!ok2xx(open)) return { status: "blocked", note: `case open → ${open.status}` };
      return { status: "pass", note: "case opened once" };
    } },
    { name: "support-ticket-create", mutating: true, run: async () => {
      const body = { subject: "ultraQA smoke", message: "automated dev probe — ignore", category: "general" };
      for (const p of ["/support/tickets", "/support/tickets/my", "/support/ticket"]) {
        const r = await apiCall("POST", p, body);
        if (r.status === 404) continue;
        if (r.status >= 500) return { status: "fail", note: `ticket ${p} → ${r.status}` };
        if (!ok2xx(r)) return { status: "blocked", note: `ticket ${p} → ${r.status}` };
        return { status: "pass", note: `ticket created via ${p}` };
      }
      return { status: "blocked", note: "no ticket-create endpoint" };
    } },
  ];

  async function runScenarios() {
    log(`scenarios: ${SCENARIOS.length} journeys (mutating gate=${SCENARIO_FLOWS ? "ON" : "OFF"})`);
    for (const sc of SCENARIOS) {
      if (sc.mutating && !SCENARIO_FLOWS) {
        recordNode({ origin: "user", kind: "scenario", path: `scenario:${sc.name}`,
          label: sc.name, status: "blocked", scenario: sc.name });
        continue;
      }
      adversarial = false; // scenarios are legitimate — a 5xx is a real bug
      const fBefore = findings.size;
      let res;
      try { res = await sc.run(); }
      catch (e) { res = { status: "error", note: String(e && e.message || e).slice(0, 90) }; }
      const status = res && res.status ? res.status : "exercised";
      recordNode({ origin: "user", kind: "scenario", path: `scenario:${sc.name}`,
        label: sc.name, status, findings: findings.size - fBefore, scenario: sc.name });
      log(`scenario ${sc.name}: ${status} (${res && res.note || ""})`);
      await postFindings().catch(() => {});
      await postNodes().catch(() => {});
    }
  }

  // ── Optional partner-origin crawl + USER-session admin RBAC assertion (§2d) ──
  const PARTNER_APP_URL = (process.env.PARTNER_APP_URL || "").replace(/\/$/, "");
  async function partnerCrawl() {
    if (!PARTNER_APP_URL) { log("partner crawl: PARTNER_APP_URL unset — skipping"); return; }
    const login = process.env.PARTNER_LOGIN || "";
    const password = process.env.PARTNER_PASSWORD || "";
    if (!login || !password) { log("partner crawl: creds unset — skipping"); return; }
    let partnerToken = null;
    try {
      // Bare in-page fetch (NOT apiCall) so the USER session's captured Mini-App
      // auth header is never sent cross-origin to partners.* — partner login
      // carries ONLY the partner creds.
      const r = await page.evaluate(async ({ url, login, password }) => {
        try {
          const resp = await fetch(url, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ login, email: login, password }),
          });
          let payload = null; const text = await resp.text();
          try { payload = JSON.parse(text); } catch { payload = text; }
          return { status: resp.status, payload };
        } catch (e) { return { status: 0, payload: String((e && e.message) || e) }; }
      }, { url: `${PARTNER_APP_URL}/api/partner/auth/login`, login, password });
      if (ok2xx(r)) {
        const p = unwrap(r.payload);
        partnerToken = p && (p.token || p.accessToken || p.partner_auth_token || p.access_token);
      }
      if (!partnerToken) {
        recordNode({ origin: "partner", kind: "route", path: "/auth/login", label: "partner login",
          status: "fail", findings: 0 });
        record("http-4xx", "/partner/auth/login", `partner login → ${r.status}`, "warning");
        return;
      }
    } catch (e) { log(`partner login: ${String(e && e.message || e).slice(0, 80)}`); return; }
    recordNode({ origin: "partner", kind: "route", path: "/auth/login", label: "partner login",
      status: "pass" });
    // Crawl a few read-only /cabinet GETs with the partner token.
    for (const p of ["/cabinet", "/cabinet/overview", "/cabinet/payouts", "/cabinet/referrals", "/cabinet/links"]) {
      try {
        const res = await page.evaluate(async ({ base, path, tok }) => {
          try {
            const r = await fetch(`${base}/api/partner${path}`, { headers: { authorization: `Bearer ${tok}` } });
            return { status: r.status };
          } catch (e) { return { status: 0, err: String(e && e.message || e) }; }
        }, { base: PARTNER_APP_URL, path: p, tok: partnerToken }).catch(() => ({ status: 0 }));
        const st = res.status >= 500 ? "fail" : (res.status >= 200 && res.status < 300 ? "exercised" : "seen");
        recordNode({ origin: "partner", kind: "route", path: p, label: `partner ${p}`, status: st });
        if (res.status >= 500) record("http-5xx", `/partner${p}`, `partner GET ${p} → ${res.status}`, "critical");
      } catch { /* best-effort */ }
    }
    await postNodes().catch(() => {});
  }

  // USER-session privilege-escalation assertion: the normal user token must NOT be
  // ADMIN/SUPPORT, and a sample /api/admin/* must return 401/403 (§2d).
  async function adminRbacAssert() {
    adversarial = false;
    const roleR = await apiCall("GET", "/admin/role");
    const role = (() => {
      const p = unwrap(roleR.payload);
      if (typeof p === "string") return p;
      return (p && (p.role || p.value || p.name)) || "";
    })();
    const elevated = /admin|support/i.test(String(role));
    if (ok2xx(roleR) && elevated) {
      record("rbac-escalation", "/admin/role",
        `USER token reports elevated role "${role}" — privilege escalation`, "critical");
      recordNode({ origin: "admin", kind: "scenario", path: "scenario:rbac-role",
        label: "user role not elevated", status: "fail" });
    } else {
      recordNode({ origin: "admin", kind: "scenario", path: "scenario:rbac-role",
        label: "user role not elevated", status: "pass" });
    }
    // a sample sensitive admin GET must be denied for the user.
    const sample = await apiCall("GET", "/admin/stats");
    const denied = sample.status === 401 || sample.status === 403;
    if (ok2xx(sample)) {
      record("rbac-escalation", "/admin/stats",
        `USER reached /admin/stats (→ ${sample.status}) — must be 401/403`, "critical");
    }
    recordNode({ origin: "admin", kind: "scenario", path: "scenario:rbac-admin-denied",
      label: "admin GET denied to user", status: ok2xx(sample) ? "fail" : (denied ? "pass" : "exercised") });
    await postFindings().catch(() => {});
    await postNodes().catch(() => {});
  }

  // ── Structured high-value coverage FIRST, so the BFS time budget can't starve
  // it (the previous order ran these last and the 600s kill cut them off): the 22
  // scenarios (buy-new provisions a sub) → the wizard (now openable) → the seeded
  // modals → admin RBAC. The BFS breadth pass then uses whatever budget remains.
  await runScenarios().catch((e) => log(`scenarios aborted: ${String((e && e.message) || e).slice(0, 90)}`));
  await wizardFlow().catch((e) => log(`wizard flow aborted: ${String((e && e.message) || e).slice(0, 90)}`));
  await exerciseModals().catch((e) => log(`modals aborted: ${String((e && e.message) || e).slice(0, 90)}`));
  await adminRbacAssert().catch((e) => log(`rbac assert aborted: ${String((e && e.message) || e).slice(0, 90)}`));

  while (frontier.length && routesDone < MAX_ROUTES && clicks < MAX_CLICKS) {
    const route = frontier.shift();
    try {
    if (route !== location_of(page)) await gotoRoute(route);
    routesDone++;
    // The route was reached — upgrade its ledger node (seed entry if it exists,
    // else a freshly-discovered route). A finding seen on this screen bumps it.
    recordNode({ kind: "route", path: route, status: "seen" });
    await harvestLinks();
    const findingsBefore = findings.size;
    await exerciseForms(route);
    if (findings.size > findingsBefore) {
      recordNode({ kind: "route", path: route, findings: findings.size - findingsBefore });
    }

    // Click visible interactive els on this screen (dedup by label per-route).
    const visited = new Set();
    for (let pass = 0; pass < 3 && clicks < MAX_CLICKS; pass++) {
      const handles = await page.$$(sel);
      log(`route=${route} pass=${pass}: ${handles.length} els, clicks=${clicks}`);
      for (const h of handles) {
        if (clicks >= MAX_CLICKS) break;
        try {
          if (!(await h.isVisible()) || !(await h.isEnabled())) continue;
          const label = ((await h.innerText().catch(() => "")) ||
            (await h.getAttribute("aria-label")) || (await h.getAttribute("href")) || "").trim().slice(0, 48);
          if (!label || visited.has(label)) continue;
          visited.add(label);
          // SAFETY (§2c): never click a destructive / real-money control during
          // exploration. Record it as a blocked button so the ledger shows we saw
          // (but deliberately did not exercise) it; mutating coverage is gated.
          if (DENY_LABEL.test(label)) {
            recordNode({ kind: "button", path: `${route}#${label}`, label, status: "blocked" });
            continue;
          }
          // Bottom-nav tab? Map its label to the seeded tab node and upgrade it.
          const tabKey = label.match(/^(\u0442\u0430\u0440\u0438\u0444\u044b|\u043a\u0435\u0439\u0441\u044b|\u0430\u043a\u043a\u0430\u0443\u043d\u0442|\u043f\u043e\u043c\u043e\u0449\u044c|plans|cases|account|help)$/i)
            ? `tab:${{ \u0442\u0430\u0440\u0438\u0444\u044b: "tariffs", \u043a\u0435\u0439\u0441\u044b: "cases", \u0430\u043a\u043a\u0430\u0443\u043d\u0442: "account", \u043f\u043e\u043c\u043e\u0449\u044c: "help",
              plans: "tariffs", cases: "cases", account: "account", help: "help" }[label.toLowerCase()]}`
            : null;
          const before = location_of(page);
          await h.click({ timeout: 2500 });
          clicks++;
          await page.waitForTimeout(800);
          // a click that changed the route discovers a new screen
          const after = location_of(page);
          if (tabKey) recordNode({ kind: "tab", path: tabKey, label, status: "exercised", clicks: 1 });
          if (after !== before && !seenRoutes.has(after)) {
            seenRoutes.add(after);
            frontier.push(after);
            recordNode({ kind: "route", path: after, status: "seen" });
          }
          // a click that stayed on-route but opened an overlay = a tab/modal state.
          if (after === before && !tabKey) {
            await trackOverlay(route, label);
          }
          // navigated away from this screen → re-anchor before continuing the pass
          if (after !== route) { await gotoRoute(route); break; }
        } catch {
          // detach during navigation is normal
        }
      }
    }
    } catch (e) {
      log(`route ${route} aborted: ${String(e.message || e).slice(0, 80)}`);
    }
    // Flush after every screen so a mid-run timeout-kill never loses findings/ledger.
    await postFindings().catch(() => {});
    await postNodes().catch(() => {});
  }
  await page.waitForTimeout(1200);

  // The legacy CRITICAL_PATH_FLOW value-flow pass (now superseded by the gated
  // mutating scenarios) only fires when its own env gate is set.
  await criticalPathFlow().catch((e) => log(`critical-path flow aborted: ${String((e && e.message) || e).slice(0, 90)}`));

  // Optional gated partner-origin crawl (separate origin + creds).
  await partnerCrawl().catch((e) => log(`partner crawl aborted: ${String((e && e.message) || e).slice(0, 90)}`));

  const posted = await postFindings();
  const postedNodeCount = await postNodes();
  const ledger = [...nodes.values()];
  const byStatus = ledger.reduce((a, n) => { a[n.status] = (a[n.status] || 0) + 1; return a; }, {});
  const unvisited = ledger.filter((n) => n.status === "expected").map((n) => `${n.kind}:${n.path}`);
  console.log(JSON.stringify({
    sut_version: SUT_VERSION, landing, routes_visited: routesDone, routes_seen: [...seenRoutes],
    clicks, findings: findings.size, posted,
    ui_nodes: ledger.length, ui_nodes_posted_last_flush: postedNodeCount, ui_status: byStatus,
    unvisited, critical_path_flow: FLOW_ON, scenario_flows: SCENARIO_FLOWS, wizard_flow: WIZARD_FLOW,
    sample: [...findings.values()].slice(0, 8),
  }, null, 1));
  await browser.close();
}

main().catch((e) => { console.error(e); process.exit(1); });
