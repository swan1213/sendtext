// SendText — zero-dependency Node server.
// Stores only encrypted blobs, keyed by a hash of the share code.
// The server never sees the code, the password or the plaintext.

const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");
const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "messages.json");

const MAX_BODY_BYTES = 1200 * 1024; // up to ~700 KB of formatted text after encryption + base64
const ALLOWED_TTLS = [600, 3600, 86400, 604800]; // 10m, 1h, 1d, 7d (seconds)
const RATE_LIMIT = { windowMs: 60_000, max: 60 }; // per IP, per minute
const MAX_STATUS_ITEMS = 50;

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".png": "image/png",
};

// ---------- storage ----------
// messages[id] = { iv, ct, createdAt, expiresAt, oneTime, pw, ownerHash, openedAt, views }
// receipts[id] = { ownerHash, openedAt, deletedAt, expiresAt }
//   kept after a message is gone (burned after reading, or deleted by the sender)
//   so the sender can still see what happened to it, until it would have expired.
let messages = {};
let receipts = {};
try {
  const saved = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
  if (saved && saved.messages) {
    messages = saved.messages;
    receipts = saved.receipts || {};
  } else {
    messages = saved || {}; // older format: just the messages
  }
} catch {
  // no saved data yet
}

let saveTimer = null;
let saveWarned = false;
function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    try {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      const tmp = DATA_FILE + ".tmp";
      fs.writeFileSync(tmp, JSON.stringify({ messages, receipts }));
      fs.renameSync(tmp, DATA_FILE);
    } catch (e) {
      // Read-only hosts (e.g. Vercel) can't write here: keep running from memory.
      if (!saveWarned) console.warn("Could not save messages to disk; keeping them in memory only:", e.message);
      saveWarned = true;
    }
  }, 500);
}

function sweepExpired() {
  const now = Date.now();
  let changed = false;
  for (const [id, m] of Object.entries(messages)) {
    if (m.expiresAt <= now) {
      delete messages[id];
      changed = true;
    }
  }
  for (const [id, r] of Object.entries(receipts)) {
    if (r.expiresAt <= now) {
      delete receipts[id];
      changed = true;
    }
  }
  if (changed) scheduleSave();
}
sweepExpired();
setInterval(sweepExpired, 60_000).unref();

// ---------- rate limiting ----------
const hits = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const entry = hits.get(ip);
  if (!entry || now - entry.start > RATE_LIMIT.windowMs) {
    hits.set(ip, { start: now, count: 1 });
    return false;
  }
  entry.count++;
  return entry.count > RATE_LIMIT.max;
}
setInterval(() => {
  const now = Date.now();
  for (const [ip, e] of hits) if (now - e.start > RATE_LIMIT.windowMs) hits.delete(ip);
}, 60_000).unref();

// ---------- helpers ----------
function sendJson(res, status, body) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(body === undefined ? "" : JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Message too large"), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

async function readJson(req, res) {
  try {
    return JSON.parse(await readBody(req));
  } catch (e) {
    sendJson(res, e.status || 400, { error: e.status ? e.message : "Invalid JSON" });
    return null;
  }
}

const isHexId = (s) => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
const isB64 = (s, max) => typeof s === "string" && s.length > 0 && s.length <= max && /^[A-Za-z0-9+/=]+$/.test(s);
const sha256 = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");

// The sender gets a random owner token; the server keeps only its hash.
function ownerMatches(ownerHash, token) {
  if (!ownerHash || typeof token !== "string" || token.length > 200) return false;
  const a = Buffer.from(ownerHash, "hex");
  const b = Buffer.from(sha256(token), "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const NOT_FOUND = { error: "No message found. It may have expired, been deleted or already been read." };

function liveMessage(id) {
  const msg = messages[id];
  if (msg && msg.expiresAt <= Date.now()) {
    delete messages[id];
    scheduleSave();
    return null;
  }
  return msg || null;
}

// What the sender sees in their Sent tab.
function statusOf(id, token) {
  const msg = liveMessage(id);
  if (msg) {
    if (!ownerMatches(msg.ownerHash, token)) return { status: "unknown" };
    return msg.openedAt
      ? { status: "opened", openedAt: msg.openedAt, views: msg.views }
      : { status: "waiting" };
  }
  const r = receipts[id];
  if (r && r.expiresAt > Date.now() && ownerMatches(r.ownerHash, token)) {
    if (r.deletedAt) return { status: "deleted", deletedAt: r.deletedAt, openedAt: r.openedAt || null };
    return { status: "opened", openedAt: r.openedAt, views: 1, burned: true };
  }
  return { status: "expired" };
}

// ---------- API ----------
async function handleApi(req, res, url) {
  const ip = req.socket.remoteAddress || "unknown";
  if (rateLimited(ip)) return sendJson(res, 429, { error: "Too many requests. Try again in a minute." });

  // POST /api/messages  { id, iv, ct, ttl, oneTime, pw }
  if (req.method === "POST" && url.pathname === "/api/messages") {
    const data = await readJson(req, res);
    if (!data) return;
    const { id, iv, ct, ttl, oneTime, pw } = data;
    if (!isHexId(id) || !isB64(iv, 32) || !isB64(ct, MAX_BODY_BYTES)) {
      return sendJson(res, 400, { error: "Invalid message payload" });
    }
    if (!ALLOWED_TTLS.includes(ttl)) return sendJson(res, 400, { error: "Invalid expiry" });
    if (messages[id] || receipts[id]) return sendJson(res, 409, { error: "Code collision, retry" });

    const now = Date.now();
    const ownerToken = crypto.randomBytes(24).toString("base64url");
    messages[id] = {
      iv,
      ct,
      createdAt: now,
      expiresAt: now + ttl * 1000,
      oneTime: !!oneTime,
      pw: !!pw,
      ownerHash: sha256(ownerToken),
      openedAt: null,
      views: 0,
    };
    scheduleSave();
    return sendJson(res, 201, { createdAt: now, expiresAt: messages[id].expiresAt, ownerToken });
  }

  // POST /api/status  { items: [{ id, token }] } — read status for the sender's Sent tab
  if (req.method === "POST" && url.pathname === "/api/status") {
    const data = await readJson(req, res);
    if (!data) return;
    const items = Array.isArray(data.items) ? data.items.slice(0, MAX_STATUS_ITEMS) : [];
    const statuses = {};
    for (const it of items) if (it && isHexId(it.id)) statuses[it.id] = statusOf(it.id, it.token);
    return sendJson(res, 200, { statuses });
  }

  // GET /api/messages/:id/meta — does it exist, does it need a password? (doesn't open it)
  const meta = url.pathname.match(/^\/api\/messages\/([a-f0-9]{64})\/meta$/);
  if (req.method === "GET" && meta) {
    const msg = liveMessage(meta[1]);
    if (!msg) return sendJson(res, 404, NOT_FOUND);
    return sendJson(res, 200, { pw: msg.pw, oneTime: msg.oneTime, expiresAt: msg.expiresAt });
  }

  const m = url.pathname.match(/^\/api\/messages\/([a-f0-9]{64})$/);

  // GET /api/messages/:id — open the message (counts as a read)
  if (req.method === "GET" && m) {
    const id = m[1];
    const msg = liveMessage(id);
    if (!msg) return sendJson(res, 404, NOT_FOUND);
    const now = Date.now();
    msg.openedAt = msg.openedAt || now;
    msg.views = (msg.views || 0) + 1;
    if (msg.oneTime) {
      delete messages[id];
      receipts[id] = { ownerHash: msg.ownerHash, openedAt: now, deletedAt: null, expiresAt: msg.expiresAt };
    }
    scheduleSave();
    const { iv, ct, createdAt, expiresAt, oneTime, pw } = msg;
    return sendJson(res, 200, { iv, ct, createdAt, expiresAt, oneTime, pw });
  }

  // DELETE /api/messages/:id — sender deletes before expiry (needs the owner token)
  if (req.method === "DELETE" && m) {
    const id = m[1];
    const token = req.headers["x-owner-token"];
    const msg = liveMessage(id);
    if (!msg) {
      const r = receipts[id];
      if (r && ownerMatches(r.ownerHash, token)) return sendJson(res, 200, { ok: true, already: true });
      return sendJson(res, 404, NOT_FOUND);
    }
    if (!ownerMatches(msg.ownerHash, token)) return sendJson(res, 403, { error: "Only the sender can delete this message" });
    delete messages[id];
    receipts[id] = { ownerHash: msg.ownerHash, openedAt: msg.openedAt, deletedAt: Date.now(), expiresAt: msg.expiresAt };
    scheduleSave();
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: "Not found" });
}

// ---------- static files ----------
function serveStatic(req, res, url) {
  let rel = decodeURIComponent(url.pathname);
  if (rel === "/") rel = "/index.html";
  const filePath = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    return res.end("Forbidden");
  }
  fs.readFile(filePath, (err, buf) => {
    if (err) {
      res.writeHead(404, { "Content-Type": "text/plain" });
      return res.end("Not found");
    }
    res.writeHead(200, {
      "Content-Type": MIME[path.extname(filePath)] || "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    });
    res.end(buf);
  });
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  if (url.pathname.startsWith("/api/")) {
    handleApi(req, res, url).catch((e) => {
      console.error(e);
      if (!res.headersSent) sendJson(res, 500, { error: "Server error" });
    });
  } else if (req.method === "GET" || req.method === "HEAD") {
    serveStatic(req, res, url);
  } else {
    res.writeHead(405);
    res.end();
  }
});

server.listen(PORT, () => {
  console.log(`SendText running at http://localhost:${PORT}`);
});
