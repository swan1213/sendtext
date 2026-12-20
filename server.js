// SendText — zero-dependency Node server.
// Stores only encrypted blobs, keyed by a hash of the share code.
// The server never sees the code or the plaintext.

const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");
const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "messages.json");

const MAX_BODY_BYTES = 1200 * 1024; // up to ~700 KB of formatted text after encryption + base64
const ALLOWED_TTLS = [600, 3600, 86400, 604800]; // 10m, 1h, 1d, 7d (seconds)
const RATE_LIMIT = { windowMs: 60_000, max: 30 }; // per IP, per minute

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".png": "image/png",
};

// ---------- storage ----------
let messages = {};
try {
  messages = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
} catch {
  messages = {};
}

let saveTimer = null;
function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = DATA_FILE + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(messages));
    fs.renameSync(tmp, DATA_FILE);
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
  res.end(JSON.stringify(body));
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

const isHexId = (s) => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
const isB64 = (s, max) => typeof s === "string" && s.length > 0 && s.length <= max && /^[A-Za-z0-9+/=]+$/.test(s);

// ---------- API ----------
async function handleApi(req, res, url) {
  const ip = req.socket.remoteAddress || "unknown";
  if (rateLimited(ip)) return sendJson(res, 429, { error: "Too many requests. Try again in a minute." });

  // POST /api/messages  { id, iv, ct, ttl, oneTime }
  if (req.method === "POST" && url.pathname === "/api/messages") {
    let data;
    try {
      data = JSON.parse(await readBody(req));
    } catch (e) {
      return sendJson(res, e.status || 400, { error: e.status ? e.message : "Invalid JSON" });
    }
    const { id, iv, ct, ttl, oneTime } = data || {};
    if (!isHexId(id) || !isB64(iv, 32) || !isB64(ct, MAX_BODY_BYTES)) {
      return sendJson(res, 400, { error: "Invalid message payload" });
    }
    if (!ALLOWED_TTLS.includes(ttl)) return sendJson(res, 400, { error: "Invalid expiry" });
    if (messages[id]) return sendJson(res, 409, { error: "Code collision, retry" });

    const now = Date.now();
    messages[id] = { iv, ct, createdAt: now, expiresAt: now + ttl * 1000, oneTime: !!oneTime };
    scheduleSave();
    return sendJson(res, 201, { createdAt: now, expiresAt: messages[id].expiresAt });
  }

  // GET /api/messages/:id
  const m = url.pathname.match(/^\/api\/messages\/([a-f0-9]{64})$/);
  if (req.method === "GET" && m) {
    const id = m[1];
    const msg = messages[id];
    if (!msg || msg.expiresAt <= Date.now()) {
      if (msg) {
        delete messages[id];
        scheduleSave();
      }
      return sendJson(res, 404, { error: "No message found. It may have expired or already been read." });
    }
    if (msg.oneTime) {
      delete messages[id];
      scheduleSave();
    }
    return sendJson(res, 200, msg);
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
      sendJson(res, 500, { error: "Server error" });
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
