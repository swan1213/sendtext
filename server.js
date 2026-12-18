// SendText — zero-dependency Node server.
// Stores only encrypted blobs, keyed by a hash of the share code.
// The server never sees the code or the plaintext.

const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT) || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");
const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "messages.json");
const FILES_DIR = path.join(DATA_DIR, "files");
const FILES_INDEX = path.join(DATA_DIR, "files.json");

const MAX_BODY_BYTES = 1200 * 1024; // up to ~700 KB of formatted text after encryption + base64
const ALLOWED_TTLS = [600, 3600, 86400, 604800]; // 10m, 1h, 1d, 7d (seconds)
const RATE_LIMIT = { windowMs: 60_000, max: 60 }; // per IP, per minute

// Attachments (encrypted in the browser; the server only sees opaque bytes).
// Files are uploaded in encrypted chunks, so size is limited by disk space, not memory.
const MAX_FILES = 10;
const MAX_TOTAL_FILE_BYTES = (Number(process.env.MAX_UPLOAD_MB) || 2048) * 1024 * 1024; // default 2 GB per message
const CHUNK_BYTES = 8 * 1024 * 1024; // plaintext chunk size the browser uses
const MAX_CHUNK_BYTES = 16 * 1024 * 1024; // largest chunk the server accepts
const CHUNK_OVERHEAD = 12 + 16; // AES-GCM IV + auth tag added to each chunk
const DISK_RESERVE_BYTES = 512 * 1024 * 1024; // keep this much disk free
const ONE_TIME_FILE_GRACE_MS = 60 * 60 * 1000; // burn-after-reading: files stay 1 h after the message is opened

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

// uploads[id] = { token, count, state: ["empty"|"uploading"|"ready"|"gone"], sizes: [bytes], total, expiresAt, oneTime }
let uploads = {};
try {
  uploads = JSON.parse(fs.readFileSync(FILES_INDEX, "utf8"));
} catch {
  uploads = {};
}
// A file whose upload was interrupted by a restart starts again from the beginning.
for (const up of Object.values(uploads)) {
  if (!up.chunks) up.chunks = Array(up.count).fill(0);
  up.state.forEach((st, i) => {
    if (st !== "uploading") return;
    up.state[i] = "empty";
    up.total -= up.sizes[i];
    up.sizes[i] = 0;
    up.chunks[i] = 0;
  });
}
const busy = new Set(); // "id:i" while a chunk of that file is being written

function writeJsonAtomic(file, data) {
  const tmp = file + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(data));
  fs.renameSync(tmp, file);
}

let saveTimer = null;
function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    fs.mkdirSync(DATA_DIR, { recursive: true });
    writeJsonAtomic(DATA_FILE, messages);
    writeJsonAtomic(FILES_INDEX, uploads);
  }, 500);
}

const filePath = (id, i) => path.join(FILES_DIR, `${id}-${i}.bin`);
const unlinkQuiet = (p) => fs.unlink(p, () => {});

function deleteUpload(id) {
  const up = uploads[id];
  if (!up) return;
  for (let i = 0; i < up.count; i++) {
    unlinkQuiet(filePath(id, i));
    unlinkQuiet(filePath(id, i) + ".part");
  }
  delete uploads[id];
  scheduleSave();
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
  for (const [id, up] of Object.entries(uploads)) if (up.expiresAt <= now) deleteUpload(id);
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

function freeDiskBytes() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const st = fs.statfsSync(DATA_DIR);
    return st.bavail * st.bsize;
  } catch {
    return Infinity; // can't tell: don't block uploads
  }
}

function tokenMatches(expected, given) {
  const a = Buffer.from(String(expected));
  const b = Buffer.from(String(given || ""));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// PUT /api/messages/:id/files/:i?chunk=n&last=0|1 — one encrypted chunk (IV + ciphertext),
// appended to the file in order. The final chunk has last=1.
function handleUpload(req, res, id, i, url) {
  const up = uploads[id];
  if (!up || up.expiresAt <= Date.now() || !tokenMatches(up.token, req.headers["x-upload-token"])) {
    return sendJson(res, 403, { error: "Upload not allowed" });
  }
  if (i >= up.count || up.state[i] === "ready" || up.state[i] === "gone") {
    return sendJson(res, 409, { error: "File already uploaded" });
  }
  const key = `${id}:${i}`;
  if (busy.has(key)) return sendJson(res, 409, { error: "Upload already in progress" });

  const n = Number(url.searchParams.get("chunk"));
  const last = url.searchParams.get("last") === "1";
  if (!Number.isInteger(n) || n !== up.chunks[i]) {
    return sendJson(res, 409, { error: "Unexpected chunk", expected: up.chunks[i] });
  }
  const len = Number(req.headers["content-length"]);
  if (!Number.isInteger(len) || len < CHUNK_OVERHEAD) return sendJson(res, 411, { error: "Content-Length required" });
  if (len > MAX_CHUNK_BYTES + CHUNK_OVERHEAD) return sendJson(res, 413, { error: "Chunk too large" });
  if (up.total + len > up.allowed) return sendJson(res, 413, { error: "Files are larger than declared" });

  busy.add(key);
  up.state[i] = "uploading";
  fs.mkdirSync(FILES_DIR, { recursive: true });
  const dest = filePath(id, i);
  const part = dest + ".part";
  const before = up.sizes[i];
  const out = fs.createWriteStream(part, { flags: n === 0 ? "w" : "a" });
  let received = 0;
  let done = false;

  const fail = (status, msg) => {
    if (done) return;
    done = true;
    out.destroy();
    // Roll the file back to its size before this chunk so the chunk can be retried.
    fs.truncate(part, before, () => busy.delete(key));
    if (!res.headersSent) sendJson(res, status, { error: msg });
    req.destroy();
  };

  req.on("data", (chunk) => {
    received += chunk.length;
    if (received > len) fail(413, "Upload larger than declared");
  });
  req.on("aborted", () => fail(400, "Upload aborted"));
  req.on("error", () => fail(400, "Upload failed"));
  out.on("error", () => fail(500, "Could not store file"));
  out.on("finish", () => {
    if (done) return;
    if (received !== len) return fail(400, "Incomplete upload");
    if (!uploads[id]) {
      done = true;
      busy.delete(key);
      unlinkQuiet(part); // message expired during upload
      return sendJson(res, 410, { error: "Message expired" });
    }
    up.sizes[i] += received;
    up.total += received;
    up.chunks[i] = n + 1;

    const finish = (body) => {
      done = true;
      busy.delete(key);
      scheduleSave();
      sendJson(res, 201, body);
    };
    if (!last) return finish({ ok: true });

    fs.rename(part, dest, (err) => {
      if (err) {
        up.sizes[i] -= received;
        up.total -= received;
        up.chunks[i] = n;
        return fail(500, "Could not store file");
      }
      up.state[i] = "ready";
      // Start the expiry clock when every file is in, so a long upload doesn't eat into it.
      if (up.state.every((st) => st === "ready")) {
        up.expiresAt = Date.now() + up.ttl * 1000;
        if (messages[id]) messages[id].expiresAt = up.expiresAt;
        return finish({ ok: true, complete: true, expiresAt: up.expiresAt });
      }
      finish({ ok: true });
    });
  });
  req.pipe(out);
}

// GET /api/messages/:id/files/:i — streams the encrypted file.
function handleDownload(req, res, id, i) {
  const up = uploads[id];
  if (!up || up.expiresAt <= Date.now() || i >= up.count || up.state[i] !== "ready") {
    return sendJson(res, 404, { error: "File not available. It may have expired or already been downloaded." });
  }
  const src = filePath(id, i);
  res.writeHead(200, {
    "Content-Type": "application/octet-stream",
    "Content-Length": up.sizes[i],
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  const stream = fs.createReadStream(src);
  stream.on("error", () => res.destroy());
  res.on("finish", () => {
    if (!up.oneTime || !uploads[id]) return;
    // Burn after reading: each file can be downloaded once.
    up.state[i] = "gone";
    unlinkQuiet(src);
    if (up.state.every((st) => st === "gone" || st === "empty")) deleteUpload(id);
    else scheduleSave();
  });
  stream.pipe(res);
}
const isB64 = (s, max) => typeof s === "string" && s.length > 0 && s.length <= max && /^[A-Za-z0-9+/=]+$/.test(s);

// ---------- API ----------
async function handleApi(req, res, url) {
  // Chunk uploads are authorised by the upload token, so they skip the rate limit
  // (a 2 GB file is ~256 requests).
  const fm = url.pathname.match(/^\/api\/messages\/([a-f0-9]{64})\/files\/(\d{1,2})$/);
  if (fm && req.method === "PUT") return handleUpload(req, res, fm[1], Number(fm[2]), url);

  const ip = req.socket.remoteAddress || "unknown";
  if (rateLimited(ip)) return sendJson(res, 429, { error: "Too many requests. Try again in a minute." });

  if (fm) {
    if (req.method === "GET") return handleDownload(req, res, fm[1], Number(fm[2]));
    return sendJson(res, 405, { error: "Method not allowed" });
  }

  // GET /api/config — limits the page should show and enforce
  if (req.method === "GET" && url.pathname === "/api/config") {
    return sendJson(res, 200, { maxFiles: MAX_FILES, maxFileBytes: MAX_TOTAL_FILE_BYTES, chunkBytes: CHUNK_BYTES });
  }

  // POST /api/messages  { id, iv, ct, ttl, oneTime, files, fileBytes }
  if (req.method === "POST" && url.pathname === "/api/messages") {
    let data;
    try {
      data = JSON.parse(await readBody(req));
    } catch (e) {
      return sendJson(res, e.status || 400, { error: e.status ? e.message : "Invalid JSON" });
    }
    const { id, iv, ct, ttl, oneTime } = data || {};
    const files = data?.files ?? 0;
    if (!Number.isInteger(files) || files < 0 || files > MAX_FILES) return sendJson(res, 400, { error: "Too many files" });
    const fileBytes = files > 0 ? data.fileBytes : 0;
    if (!Number.isInteger(fileBytes) || fileBytes < 0) return sendJson(res, 400, { error: "Invalid file size" });
    if (fileBytes > MAX_TOTAL_FILE_BYTES) {
      return sendJson(res, 413, { error: `Files are limited to ${Math.round(MAX_TOTAL_FILE_BYTES / 1024 / 1024)} MB per message` });
    }
    if (fileBytes > 0 && freeDiskBytes() < fileBytes + DISK_RESERVE_BYTES) {
      return sendJson(res, 507, { error: "The server doesn't have enough storage space for these files right now." });
    }
    if (!isHexId(id) || !isB64(iv, 32) || !isB64(ct, MAX_BODY_BYTES)) {
      return sendJson(res, 400, { error: "Invalid message payload" });
    }
    if (!ALLOWED_TTLS.includes(ttl)) return sendJson(res, 400, { error: "Invalid expiry" });
    if (messages[id] || uploads[id]) return sendJson(res, 409, { error: "Code collision, retry" });

    const now = Date.now();
    const expiresAt = now + ttl * 1000;
    messages[id] = { iv, ct, createdAt: now, expiresAt, oneTime: !!oneTime };
    let uploadToken;
    if (files > 0) {
      uploadToken = crypto.randomBytes(24).toString("hex");
      uploads[id] = {
        token: uploadToken,
        count: files,
        state: Array(files).fill("empty"),
        sizes: Array(files).fill(0),
        chunks: Array(files).fill(0),
        total: 0,
        // declared size + per-chunk encryption overhead (with slack for small chunks)
        allowed: fileBytes + (Math.ceil(fileBytes / (1024 * 1024)) + files) * CHUNK_OVERHEAD,
        ttl,
        expiresAt,
        oneTime: !!oneTime,
      };
    }
    scheduleSave();
    return sendJson(res, 201, { createdAt: now, expiresAt, uploadToken });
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
      // Give the receiver time to download the attachments, then they go too.
      if (uploads[id]) uploads[id].expiresAt = Math.min(uploads[id].expiresAt, Date.now() + ONE_TIME_FILE_GRACE_MS);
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
