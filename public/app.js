(() => {
  "use strict";

  // ---------- constants ----------
  const ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // no 0/O/1/I — easy to read aloud
  const CODE_LEN = 8;
  const MAX_CHARS = 50000;
  const MAX_HTML_BYTES = 700 * 1024; // formatted HTML is much larger than the visible text
  // File limits come from the server (GET /api/config); these are fallbacks.
  const limits = { maxFiles: 10, maxFileBytes: 2 * 1024 * 1024 * 1024, chunkBytes: 8 * 1024 * 1024 };
  const MAX_FILES = 10;
  const BIG_FILE = 200 * 1024 * 1024; // above this, stream downloads straight to disk when the browser allows
  fetch("api/config")
    .then((r) => r.json())
    .then((c) => {
      Object.assign(limits, c);
      const el = document.querySelector("#max-size");
      if (el) el.textContent = fmtSize(limits.maxFileBytes);
    })
    .catch(() => {});
  const { sanitize, sanitizeToFragment, textToHtml } = window.SendTextSanitizer;
  const KDF_ITERATIONS = 200000;
  const SALT = new TextEncoder().encode("sendtext-v1");
  const STORE = { sent: "sendtext.sent", received: "sendtext.received" };

  const $ = (s) => document.querySelector(s);
  const $$ = (s) => document.querySelectorAll(s);

  // ---------- helpers ----------
  const formatCode = (c) => c.slice(0, 4) + "-" + c.slice(4);
  const normalizeCode = (s) => s.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const isValidCode = (c) => c.length === CODE_LEN && [...c].every((ch) => ALPHABET.includes(ch));

  function randomCode() {
    const bytes = crypto.getRandomValues(new Uint8Array(CODE_LEN));
    return [...bytes].map((b) => ALPHABET[b % ALPHABET.length]).join(""); // 256 % 32 == 0, no bias
  }

  function toB64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }
  const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  function timeLeft(ts) {
    const ms = ts - Date.now();
    if (ms <= 0) return "expired";
    const m = Math.round(ms / 60000);
    if (m < 60) return `${Math.max(m, 1)} min left`;
    const h = Math.round(m / 60);
    if (h < 48) return `${h} h left`;
    return `${Math.round(h / 24)} days left`;
  }
  const fmtDate = (ts) => new Date(ts).toLocaleString();
  function fmtSize(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
    return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
  }
  const isZip = (name) => /\.(zip|7z|rar|tar|gz|tgz)$/i.test(name);
  const FILE_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z"/><path d="M14 2v5h6"/></svg>';
  const ZIP_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7z"/><path d="M14 2v5h6"/><path d="M10 6h1M10 9h1M10 12h1M10 15h1v3h-1z"/></svg>';

  let toastTimer;
  function toast(msg, isError = false) {
    const t = $("#toast");
    t.textContent = msg;
    t.classList.toggle("error", isError);
    t.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove("show"), 2600);
  }

  // Copy plain text, or rich text (HTML + plain fallback) when html is given.
  async function copy(text, html) {
    try {
      if (html && window.ClipboardItem && navigator.clipboard?.write) {
        await navigator.clipboard.write([
          new ClipboardItem({
            "text/html": new Blob([html], { type: "text/html" }),
            "text/plain": new Blob([text], { type: "text/plain" }),
          }),
        ]);
      } else {
        await navigator.clipboard.writeText(text);
      }
    } catch {
      // Fallback: synchronous copy event lets us set both formats.
      const onCopy = (e) => {
        e.preventDefault();
        e.clipboardData.setData("text/plain", text);
        if (html) e.clipboardData.setData("text/html", html);
      };
      document.addEventListener("copy", onCopy, { once: true });
      document.execCommand("copy");
      document.removeEventListener("copy", onCopy);
    }
    toast(html ? "Copied with formatting" : "Copied to clipboard");
  }

  // Message payload: v2 = { v, html, text }. Older messages were plain text.
  function parseFiles(list) {
    if (!Array.isArray(list)) return [];
    return list.slice(0, MAX_FILES).map((f) => ({
      name: String(f?.name || "file").replace(/[\\/:*?"<>|\x00-\x1f]/g, "_").slice(0, 255) || "file",
      size: Number(f?.size) || 0,
      type: /^[\w.+-]+\/[\w.+-]+$/.test(f?.type || "") ? f.type : "application/octet-stream",
      chunk: Number.isInteger(f?.chunk) && f.chunk > 0 ? f.chunk : 0, // 0 = old single-piece format
    }));
  }
  function parsePayload(plain) {
    try {
      const o = JSON.parse(plain);
      if (o && o.v === 2 && typeof o.html === "string") {
        return { html: sanitize(o.html), text: String(o.text || ""), files: parseFiles(o.files) };
      }
    } catch {}
    return { html: textToHtml(plain), text: plain, files: [] };
  }
  const itemHtml = (item) => (item.html ? sanitize(item.html) : textToHtml(item.text || ""));

  function htmlToText(html) {
    const box = document.createElement("div");
    box.appendChild(sanitizeToFragment(html));
    box.style.cssText = "position:fixed;left:-9999px;top:0;white-space:normal";
    document.body.appendChild(box);
    const t = box.innerText; // innerText respects block layout → sensible line breaks
    box.remove();
    return t;
  }

  // ---------- crypto (all client-side) ----------
  function requireCrypto() {
    if (!window.crypto || !crypto.subtle) {
      throw new Error("Encryption needs a secure page. Open SendText over https:// or http://localhost.");
    }
  }

  async function lookupId(code) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("sendtext-id:" + code));
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function deriveKey(code) {
    const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(code), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: SALT, iterations: KDF_ITERATIONS, hash: "SHA-256" },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encrypt(key, text) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(text));
    return { iv: toB64(iv), ct: toB64(ct) };
  }

  // Files are split into chunks; each is stored as IV (12 bytes) + ciphertext (+16-byte tag).
  // The chunk's file index, position and "last" flag are authenticated, so chunks can't be
  // reordered, swapped between files or cut off without decryption failing.
  const CHUNK_OVERHEAD = 28;
  const SMALL_CHUNK = 1_000_000; // + 28 bytes still fits under nginx's default 1 MB body limit
  const chunkAad = (fileIdx, n, last) => new TextEncoder().encode(`sendtext-chunk:${fileIdx}:${n}:${last ? 1 : 0}`);
  const chunkCount = (size, chunk) => Math.max(1, Math.ceil(size / chunk));

  async function encryptChunk(key, plain, fileIdx, n, last) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: chunkAad(fileIdx, n, last) }, key, plain);
    return new Blob([iv, ct], { type: "application/octet-stream" });
  }
  function decryptChunk(key, bytes, fileIdx, n, last) {
    return crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bytes.subarray(0, 12), additionalData: chunkAad(fileIdx, n, last) },
      key,
      bytes.subarray(12)
    );
  }
  // Old format (before chunking): the whole file in one piece, no additional data.
  function decryptWhole(key, bytes) {
    return crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.subarray(0, 12) }, key, bytes.subarray(12));
  }

  async function decrypt(code, iv, ct) {
    const key = await deriveKey(code);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(iv) }, key, fromB64(ct));
    return new TextDecoder().decode(pt);
  }

  // ---------- local history ----------
  const load = (k) => {
    try { return JSON.parse(localStorage.getItem(STORE[k])) || []; } catch { return []; }
  };
  function save(k, arr) {
    arr = arr.slice(0, 100);
    // Formatted messages can be large: drop the oldest entries if storage is full.
    while (true) {
      try {
        localStorage.setItem(STORE[k], JSON.stringify(arr));
        return;
      } catch {
        if (!arr.length) return;
        arr.pop();
      }
    }
  }

  // ---------- tabs ----------
  function showTab(name) {
    $$(".tab").forEach((b) => {
      const on = b.dataset.tab === name;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on);
    });
    $$(".panel").forEach((p) => p.classList.toggle("active", p.id === "panel-" + name));
    if (name === "sent" || name === "received") renderHistory(name);
    if (name === "send" && $("#send-result").hidden) $("#send-text").focus();
    if (name === "receive" && $("#receive-result").hidden) $("#receive-code").focus();
  }
  $$(".tab").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));

  // ---------- send ----------
  const sendText = $("#send-text");
  const charCount = $("#char-count");
  try { document.execCommand("defaultParagraphSeparator", false, "p"); } catch {}

  const editorText = () => sendText.innerText.replace(/\n$/, "");
  const editorIsEmpty = () => !editorText().trim() && !sendText.querySelector("table, hr, li");

  function onEditorChange() {
    const n = editorText().length;
    charCount.textContent = `${n.toLocaleString()} / ${MAX_CHARS.toLocaleString()}`;
    charCount.classList.toggle("over", n > MAX_CHARS);
    sendText.classList.toggle("is-empty", editorIsEmpty());
    updateToolbar();
  }
  sendText.addEventListener("input", onEditorChange);

  sendText.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      $("#send-btn").click();
    }
  });

  // Keep formatting on paste, but only safe formatting.
  sendText.addEventListener("paste", (e) => {
    const cd = e.clipboardData;
    if (!cd) return;
    e.preventDefault();
    if (cd.files && cd.files.length && !cd.getData("text/html") && !cd.getData("text/plain")) {
      addFiles(cd.files);
      return;
    }
    const html = cd.getData("text/html");
    if (html) {
      const clean = sanitize(html);
      if (clean.trim()) {
        document.execCommand("insertHTML", false, clean);
        onEditorChange();
        return;
      }
    }
    const text = cd.getData("text/plain");
    if (text) document.execCommand("insertText", false, text);
    onEditorChange();
  });

  // Dropped content goes through the same path.
  sendText.addEventListener("drop", (e) => {
    if (e.dataTransfer?.files?.length) {
      e.preventDefault();
      e.stopPropagation();
      addFiles(e.dataTransfer.files);
      return;
    }
    const html = e.dataTransfer?.getData("text/html");
    if (!html) return;
    e.preventDefault();
    document.execCommand("insertHTML", false, sanitize(html));
    onEditorChange();
  });

  // ---------- formatting toolbar ----------
  let savedRange = null;
  document.addEventListener("selectionchange", () => {
    const sel = document.getSelection();
    if (sel.rangeCount && sendText.contains(sel.anchorNode)) {
      savedRange = sel.getRangeAt(0).cloneRange();
      updateToolbar();
    }
  });
  function restoreSelection() {
    sendText.focus();
    if (!savedRange) return;
    const sel = document.getSelection();
    sel.removeAllRanges();
    sel.addRange(savedRange);
  }

  function updateToolbar() {
    $$(".tb[data-cmd]").forEach((b) => {
      const cmd = b.dataset.cmd;
      let on = false;
      try {
        if (cmd === "formatBlock") on = document.queryCommandValue("formatBlock").toLowerCase() === b.dataset.value;
        else if (!["createLink", "removeFormat"].includes(cmd)) on = document.queryCommandState(cmd);
      } catch {}
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", on);
    });
    try {
      const block = document.queryCommandValue("formatBlock").toLowerCase();
      $("#fmt-block").value = ["h1", "h2", "h3", "pre"].includes(block) ? block : "p";
    } catch {}
  }

  $$(".tb[data-cmd]").forEach((b) => {
    b.addEventListener("mousedown", (e) => e.preventDefault()); // keep the text selection
    b.addEventListener("click", () => {
      restoreSelection();
      const cmd = b.dataset.cmd;
      if (cmd === "formatBlock") {
        const current = document.queryCommandValue("formatBlock").toLowerCase();
        document.execCommand("formatBlock", false, current === b.dataset.value ? "p" : b.dataset.value);
      } else if (cmd === "createLink") {
        let url = prompt("Link address (https://…)");
        if (!url) return;
        url = url.trim();
        if (!/^(https?:|mailto:)/i.test(url)) url = "https://" + url;
        if (document.getSelection().isCollapsed) {
          document.execCommand("insertHTML", false, sanitize(`<a href="${url.replace(/"/g, "%22")}">${url.replace(/[<>&]/g, "")}</a>`));
        } else {
          document.execCommand("createLink", false, url);
        }
      } else if (cmd === "removeFormat") {
        document.execCommand("removeFormat");
        document.execCommand("unlink");
        document.execCommand("formatBlock", false, "p");
      } else {
        document.execCommand(cmd);
      }
      onEditorChange();
    });
  });

  $("#fmt-block").addEventListener("change", (e) => {
    restoreSelection();
    document.execCommand("formatBlock", false, e.target.value);
    onEditorChange();
  });

  function resetEditor() {
    sendText.innerHTML = "";
    onEditorChange();
  }

  $("#send-btn").addEventListener("click", async () => {
    const hasText = !editorIsEmpty();
    const text = hasText ? editorText() : "";
    if (!hasText && !attachments.length) return toast("Write some text or attach a file first", true);
    if (text.length > MAX_CHARS) return toast("Text is too long", true);
    const html = hasText ? sanitize(sendText.innerHTML) : "";
    const fileBytes = attachments.reduce((n, f) => n + f.size, 0);
    // The chunk size is stored (encrypted) in the message, so it is fixed per message.
    const build = (chunk) => {
      const filesMeta = attachments.map((f) => ({ name: f.name, size: f.size, type: f.type || "application/octet-stream", chunk }));
      return { filesMeta, payload: JSON.stringify({ v: 2, html, text, files: filesMeta }) };
    };
    if (new TextEncoder().encode(build(limits.chunkBytes).payload).length > MAX_HTML_BYTES) {
      return toast("This formatted text is too large. Try clearing some formatting.", true);
    }

    const btn = $("#send-btn");
    btn.disabled = true;
    const labelEl = btn.querySelector(".btn-label");
    const label = labelEl.textContent;
    labelEl.textContent = "Encrypting…";

    try {
      requireCrypto();
      const ttl = Number($("#send-ttl").value);
      const oneTime = $("#send-once").checked;

      const createAndUpload = async (chunk) => {
        const { filesMeta, payload } = build(chunk);
        let code, key, id, res, data;
        for (let attempt = 0; attempt < 5; attempt++) {
          code = randomCode();
          [id, key] = await Promise.all([lookupId(code), deriveKey(code)]);
          const enc = await encrypt(key, payload);
          res = await fetch("api/messages", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ id, ...enc, ttl, oneTime, files: attachments.length, fileBytes }),
          });
          data = await res.json().catch(() => ({}));
          if (res.status !== 409) break;
        }
        if (!res.ok) throw new Error(data.error || `Could not send message (HTTP ${res.status})`);

        if (attachments.length) {
          const started = Date.now();
          const result = await uploadAll(key, id, data.uploadToken, attachments, chunk, (sent, total) => {
            const pct = Math.min(100, Math.floor((sent / total) * 100));
            const secs = (Date.now() - started) / 1000;
            const speed = secs > 1 ? ` · ${fmtSize(sent / secs)}/s` : "";
            labelEl.textContent = `Uploading ${pct}% (${fmtSize(sent)} of ${fmtSize(total)}${speed})`;
            setProgress(pct);
          });
          if (result?.expiresAt) data.expiresAt = result.expiresAt; // expiry starts once upload finishes
        }
        return { code, data, filesMeta };
      };

      // If a proxy in front of the server (e.g. nginx, default 1 MB) rejects our chunks,
      // start again with chunks small enough to pass. Remembered for this browser tab.
      const preferred = Number(sessionStorage.getItem("sendtext.chunk")) || limits.chunkBytes;
      let result;
      try {
        result = await createAndUpload(preferred);
      } catch (e) {
        if (!e.blockedByProxy || preferred <= SMALL_CHUNK) throw e;
        toast("The server limits upload size. Retrying with smaller pieces (slower)…");
        sessionStorage.setItem("sendtext.chunk", String(SMALL_CHUNK));
        result = await createAndUpload(SMALL_CHUNK);
      }
      const { code, data, filesMeta } = result;

      const sent = load("sent");
      sent.unshift({ code, text, html, files: filesMeta, createdAt: data.createdAt, expiresAt: data.expiresAt, oneTime });
      save("sent", sent);
      updateCounts();

      const link = `${location.origin}${location.pathname}#${code}`;
      $("#result-code").textContent = formatCode(code);
      $("#result-link").value = link;
      $("#result-info").textContent =
        `Expires ${fmtDate(data.expiresAt)}` + (oneTime ? " · deleted after first read" : "");
      $("#send-form").hidden = true;
      $("#send-result").hidden = false;
      toast("Message sent");
    } catch (e) {
      toast(e.message || "Something went wrong", true);
    } finally {
      btn.disabled = false;
      labelEl.textContent = label;
      setProgress(null);
    }
  });

  function setProgress(pct) {
    const bar = $("#send-progress");
    bar.hidden = pct == null;
    bar.firstElementChild.style.width = `${pct || 0}%`;
  }

  function putChunk(url, token, blob, onProgress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("PUT", url);
      xhr.setRequestHeader("X-Upload-Token", token);
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded);
      xhr.onload = () => {
        let body = {};
        try { body = JSON.parse(xhr.responseText); } catch {}
        if (xhr.status >= 200 && xhr.status < 300) return resolve(body);
        // No JSON error means the response came from something in front of SendText (a proxy).
        const fromProxy = !body.error;
        let msg = body.error || `File upload failed (HTTP ${xhr.status})`;
        if (xhr.status === 413 && fromProxy) {
          msg =
            "The web server in front of SendText rejects uploads this large. " +
            "Raise its upload limit (nginx: client_max_body_size 20m;).";
        }
        reject(Object.assign(new Error(msg), { status: xhr.status, body, fromProxy }));
      };
      xhr.onerror = () => reject(Object.assign(new Error("File upload failed. Check your connection."), { status: 0 }));
      xhr.send(blob);
    });
  }

  // Upload every file as encrypted chunks, in order, retrying a failed chunk a few times.
  async function uploadAll(key, id, token, files, chunk, onProgress) {
    const total = files.reduce((n, f) => n + f.size, 0) || 1;
    let done = 0;
    let result = null;
    onProgress(0, total);
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      const count = chunkCount(f.size, chunk);
      for (let n = 0; n < count; n++) {
        const start = n * chunk;
        const end = Math.min(f.size, start + chunk);
        const last = n === count - 1;
        const blob = await encryptChunk(key, await f.slice(start, end).arrayBuffer(), i, n, last);
        const url = `api/messages/${id}/files/${i}?chunk=${n}&last=${last ? 1 : 0}`;
        for (let attempt = 1; ; attempt++) {
          try {
            const body = await putChunk(url, token, blob, (loaded) =>
              onProgress(done + Math.min(end - start, Math.round((loaded / blob.size) * (end - start))), total)
            );
            if (body.complete) result = body;
            break;
          } catch (e) {
            // Rejected before reaching SendText: a proxy size limit. Some proxies reset the
            // connection instead of answering 413, which shows up as status 0 on the first chunk.
            if ((e.status === 413 && e.fromProxy) || (e.status === 0 && done === 0 && attempt >= 2)) {
              e.blockedByProxy = true;
              throw e;
            }
            // The server already has this chunk (the response was lost): carry on.
            if (e.status === 409 && e.body?.expected === n + 1) break;
            const retryable = e.status === 0 || e.status >= 500 || (e.status === 409 && e.body?.error === "Upload already in progress");
            if (!retryable || attempt >= 4) throw e;
            await new Promise((r) => setTimeout(r, 1000 * attempt));
          }
        }
        done += end - start;
        onProgress(done, total);
      }
    }
    return result;
  }

  // ---------- attachments (send) ----------
  let attachments = [];
  const fileInput = $("#file-input");
  const dropzone = $("#dropzone");

  function addFiles(list) {
    const incoming = [...list].filter((f) => f.size > 0 || f.type); // skip folders (size 0, no type)
    if ([...list].length && !incoming.length) return toast("Folders can't be attached. Zip the folder first.", true);
    for (const f of incoming) {
      if (attachments.some((a) => a.name === f.name && a.size === f.size && a.lastModified === f.lastModified)) continue;
      if (attachments.length >= MAX_FILES) { toast(`You can attach up to ${MAX_FILES} files`, true); break; }
      const total = attachments.reduce((n, a) => n + a.size, 0) + f.size;
      if (total > limits.maxFileBytes) {
        toast(`"${f.name}" doesn't fit: files are limited to ${fmtSize(limits.maxFileBytes)} per message`, true);
        continue;
      }
      attachments.push(f);
    }
    renderAttachments();
  }

  function fileRow(name, size, icon) {
    const li = document.createElement("li");
    li.className = "file-item";
    const ic = document.createElement("span");
    ic.className = "file-icon" + (isZip(name) ? " zip" : "");
    ic.innerHTML = icon || (isZip(name) ? ZIP_ICON : FILE_ICON);
    const info = document.createElement("span");
    info.className = "file-info";
    const n = document.createElement("span");
    n.className = "file-name";
    n.textContent = name;
    n.title = name;
    const sz = document.createElement("span");
    sz.className = "file-size";
    sz.textContent = fmtSize(size);
    info.append(n, sz);
    li.append(ic, info);
    return li;
  }

  function renderAttachments() {
    const list = $("#file-list");
    list.replaceChildren();
    attachments.forEach((f, i) => {
      const li = fileRow(f.name, f.size);
      const rm = document.createElement("button");
      rm.type = "button";
      rm.className = "icon-btn del";
      rm.textContent = "Remove";
      rm.addEventListener("click", () => {
        attachments.splice(i, 1);
        renderAttachments();
      });
      li.appendChild(rm);
      list.appendChild(li);
    });
    if (attachments.length > 1) {
      const total = document.createElement("li");
      total.className = "file-total";
      total.textContent = `${attachments.length} files · ${fmtSize(attachments.reduce((n, a) => n + a.size, 0))}`;
      list.appendChild(total);
    }
  }

  fileInput.addEventListener("change", () => {
    addFiles(fileInput.files);
    fileInput.value = "";
  });
  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); }
  });
  const hasFiles = (e) => [...(e.dataTransfer?.types || [])].includes("Files");
  ["dragenter", "dragover"].forEach((t) =>
    dropzone.addEventListener(t, (e) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      dropzone.classList.add("drag");
    })
  );
  ["dragleave", "drop"].forEach((t) => dropzone.addEventListener(t, () => dropzone.classList.remove("drag")));
  dropzone.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    addFiles(e.dataTransfer.files);
  });
  // Dropping a file anywhere else on the page must not open it in the browser.
  window.addEventListener("dragover", (e) => hasFiles(e) && e.preventDefault());
  window.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    if ($("#panel-send").classList.contains("active") && !$("#send-form").hidden) addFiles(e.dataTransfer.files);
  });

  $("#send-clear").addEventListener("click", () => {
    resetEditor();
    sendText.focus();
  });

  $("#send-another").addEventListener("click", () => {
    resetEditor();
    attachments = [];
    renderAttachments();
    $("#send-result").hidden = true;
    $("#send-form").hidden = false;
    sendText.focus();
  });

  // ---------- receive ----------
  const codeInput = $("#receive-code");
  codeInput.addEventListener("input", () => {
    const c = normalizeCode(codeInput.value).slice(0, CODE_LEN);
    codeInput.value = c.length > 4 ? formatCode(c) : c;
  });

  let currentReceived = null;
  $("#receive-copy").addEventListener("click", () => {
    if (currentReceived) copy(currentReceived.text, currentReceived.html);
  });
  $("#receive-copy-plain").addEventListener("click", () => {
    if (currentReceived) copy(currentReceived.text);
  });

  function renderReceivedFiles(oneTime) {
    const { files } = currentReceived;
    const wrap = $("#receive-files");
    const list = $("#receive-file-list");
    list.replaceChildren();
    wrap.hidden = !files.length;
    files.forEach((f, i) => {
      const li = fileRow(f.name, f.size);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-primary btn-sm";
      btn.textContent = "Download";
      btn.addEventListener("click", () => downloadFile(i, btn));
      li.appendChild(btn);
      list.appendChild(li);
    });
    if (files.length > 1) {
      const all = document.createElement("li");
      all.className = "file-total";
      const b = document.createElement("button");
      b.type = "button";
      b.className = "link-btn";
      b.textContent = "Download all";
      b.addEventListener("click", async () => {
        const totalSize = files.reduce((n, f) => n + f.size, 0);
        let dir = null;
        if (totalSize > BIG_FILE && window.showDirectoryPicker) {
          try {
            dir = await window.showDirectoryPicker({ mode: "readwrite" });
          } catch (e) {
            if (e.name === "AbortError") return;
          }
        }
        for (const btn of list.querySelectorAll(".file-item .btn")) await downloadFile(+btn.dataset.idx, btn, dir);
      });
      all.append(`${files.length} files · ${fmtSize(files.reduce((n, f) => n + f.size, 0))} · `, b);
      list.appendChild(all);
    }
    list.querySelectorAll(".file-item .btn").forEach((b, i) => (b.dataset.idx = i));
  }

  function saveBlob(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  // Download, decrypt chunk by chunk, and save. Large files go straight to disk when the
  // browser supports it (Chrome, Edge), so a multi-GB file doesn't have to fit in memory.
  async function downloadFile(i, btn, dir = null) {
    const cur = currentReceived;
    const f = cur.files[i];
    if (cur.cache.has(i)) return saveBlob(cur.cache.get(i), f.name);
    if (btn.dataset.saved) return toast(`"${f.name}" was already saved to your disk`);

    let writable = null;
    try {
      if (dir) {
        writable = await (await dir.getFileHandle(f.name, { create: true })).createWritable();
      } else if (f.size > BIG_FILE && window.showSaveFilePicker) {
        // Must run before any other await so it still counts as part of the click.
        const handle = await window.showSaveFilePicker({ suggestedName: f.name });
        writable = await handle.createWritable();
      }
    } catch (e) {
      if (e.name === "AbortError") return; // user cancelled the save dialog
      writable = null;
    }

    btn.disabled = true;
    const parts = [];
    try {
      const key = await deriveKey(cur.code);
      const res = await fetch(`api/messages/${cur.id}/files/${i}`, { cache: "no-store" });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || "Could not download file");
      }
      const totalBytes = Number(res.headers.get("Content-Length")) || 0;
      const reader = res.body.getReader();
      const sink = async (plain) => (writable ? writable.write(plain) : parts.push(plain));
      let got = 0;
      const progress = (v) => {
        got += v;
        if (totalBytes) btn.textContent = `${Math.floor((got / totalBytes) * 100)}%`;
      };

      if (!f.chunk) {
        // Old single-piece format.
        const chunks = [];
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          progress(value.length);
        }
        btn.textContent = "Decrypting…";
        await sink(await decryptWhole(key, new Uint8Array(await new Blob(chunks).arrayBuffer())));
      } else {
        const enc = f.chunk + CHUNK_OVERHEAD;
        const count = chunkCount(f.size, f.chunk);
        let buf = new Uint8Array(enc);
        let fill = 0;
        let n = 0;
        const flush = async (bytes) => {
          if (n >= count) throw new Error("File is longer than expected");
          await sink(await decryptChunk(key, bytes, i, n, n === count - 1));
          n++;
        };
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          progress(value.length);
          let off = 0;
          while (off < value.length) {
            const take = Math.min(enc - fill, value.length - off);
            buf.set(value.subarray(off, off + take), fill);
            fill += take;
            off += take;
            if (fill === enc) {
              await flush(buf);
              buf = new Uint8Array(enc);
              fill = 0;
            }
          }
        }
        if (fill > 0) await flush(buf.subarray(0, fill));
        if (n !== count) throw new Error("The download was incomplete. Please try again.");
      }

      if (writable) {
        await writable.close();
        btn.dataset.saved = "1";
        btn.textContent = "Saved";
      } else {
        const blob = new Blob(parts, { type: f.type });
        if (blob.size <= BIG_FILE) cur.cache.set(i, blob);
        saveBlob(blob, f.name);
        btn.textContent = "Save again";
      }
      btn.classList.replace("btn-primary", "btn-ghost");
    } catch (e) {
      if (writable) await writable.abort().catch(() => {});
      btn.textContent = "Download";
      toast(e.name === "OperationError" ? "Could not decrypt this file" : e.message, true);
    } finally {
      btn.disabled = false;
    }
  }

  async function receive(code) {
    const btn = $("#receive-btn");
    const labelEl = btn.querySelector(".btn-label");
    btn.disabled = true;
    labelEl.textContent = "Decrypting…";
    try {
      requireCrypto();
      const id = await lookupId(code);
      const res = await fetch("api/messages/" + id, { cache: "no-store" });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "Could not get message");

      const { html, text, files } = parsePayload(await decrypt(code, data.iv, data.ct));
      currentReceived = { html, text: text || htmlToText(html), files, code, id, cache: new Map() };

      const received = load("received").filter((r) => r.code !== code);
      received.unshift({ code, text: currentReceived.text, html, files, receivedAt: Date.now(), sentAt: data.createdAt });
      save("received", received);
      updateCounts();

      const note = $("#receive-note");
      note.classList.toggle("warn", data.oneTime);
      note.textContent = data.oneTime
        ? "This message was set to delete after the first read. It is now gone from the server (the text is kept in your Received tab)."
        : `Sent ${fmtDate(data.createdAt)} · ${timeLeft(data.expiresAt)} on the server`;
      $("#receive-view").replaceChildren(sanitizeToFragment(html));
      const hasText = !!currentReceived.text.trim();
      $("#receive-text-wrap").hidden = !hasText;
      $("#receive-copy").hidden = !hasText;
      $("#receive-copy-plain").hidden = !hasText;
      renderReceivedFiles(data.oneTime);
      if (files.length && data.oneTime) {
        note.textContent += " Download the attachments now: each can be downloaded once, within 1 hour.";
      }
      $("#receive-form").hidden = true;
      $("#receive-result").hidden = false;
    } catch (e) {
      toast(e.name === "OperationError" ? "Could not decrypt this message" : e.message, true);
    } finally {
      btn.disabled = false;
      labelEl.textContent = "Decrypt message";
    }
  }

  $("#receive-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const code = normalizeCode(codeInput.value);
    if (!isValidCode(code)) return toast("Enter a valid 8-character code", true);
    receive(code);
  });

  $("#receive-another").addEventListener("click", () => {
    codeInput.value = "";
    $("#receive-result").hidden = true;
    $("#receive-form").hidden = false;
    codeInput.focus();
  });

  // ---------- history ----------
  function updateCounts() {
    for (const kind of ["sent", "received"]) {
      const n = load(kind).length;
      const el = $("#count-" + kind);
      el.textContent = n > 99 ? "99+" : n;
      el.hidden = n === 0;
    }
  }

  function renderHistory(kind) {
    updateCounts();
    const list = $("#list-" + kind);
    const items = load(kind);
    list.replaceChildren();

    if (!items.length) {
      const li = document.createElement("li");
      li.className = "empty";
      li.textContent = kind === "sent" ? "You haven't sent anything yet." : "You haven't received anything yet.";
      list.appendChild(li);
      return;
    }

    items.forEach((item, idx) => {
      const li = document.createElement("li");

      const head = document.createElement("div");
      const codeEl = document.createElement("span");
      codeEl.className = "h-code";
      codeEl.textContent = formatCode(item.code);
      head.appendChild(codeEl);

      if (kind === "sent") {
        const expired = item.expiresAt <= Date.now();
        const b = document.createElement("span");
        b.className = "badge " + (expired ? "expired" : "live");
        b.textContent = expired ? "expired" : timeLeft(item.expiresAt);
        head.appendChild(b);
        if (item.oneTime) {
          const o = document.createElement("span");
          o.className = "badge once";
          o.textContent = "one read";
          head.appendChild(o);
        }
      }

      const actions = document.createElement("div");
      actions.className = "h-actions";
      const mk = (label, cls, fn) => {
        const b = document.createElement("button");
        b.className = "icon-btn " + cls;
        b.textContent = label;
        b.addEventListener("click", fn);
        actions.appendChild(b);
      };
      const preview = document.createElement("div");
      preview.className = "h-preview doc";
      preview.appendChild(sanitizeToFragment(itemHtml(item)));

      mk("Expand", "", (e) => {
        const open = preview.classList.toggle("open");
        e.target.textContent = open ? "Collapse" : "Expand";
      });
      mk("Copy", "", () => copy(item.text || htmlToText(itemHtml(item)), itemHtml(item)));
      if (kind === "sent") mk("Copy code", "", () => copy(formatCode(item.code)));
      mk("Delete", "del", () => {
        const arr = load(kind);
        arr.splice(idx, 1);
        save(kind, arr);
        renderHistory(kind);
      });

      let chips = null;
      if (item.files?.length) {
        chips = document.createElement("div");
        chips.className = "h-files";
        for (const f of item.files) {
          const c = document.createElement("span");
          c.className = "chip";
          c.textContent = `${f.name} · ${fmtSize(f.size)}`;
          chips.appendChild(c);
        }
      }

      const meta = document.createElement("div");
      meta.className = "h-meta";
      meta.textContent = kind === "sent" ? `Sent ${fmtDate(item.createdAt)}` : `Received ${fmtDate(item.receivedAt)}`;

      li.append(head, actions, preview);
      if (chips) li.append(chips);
      li.append(meta);
      list.appendChild(li);
    });
  }

  $$("[data-clear]").forEach((b) =>
    b.addEventListener("click", () => {
      const kind = b.dataset.clear;
      if (!load(kind).length) return;
      if (confirm(`Delete all ${kind} messages from this browser?`)) {
        save(kind, []);
        renderHistory(kind);
      }
    })
  );

  // ---------- copy buttons ----------
  $$("[data-copy]").forEach((b) =>
    b.addEventListener("click", () => {
      const el = $(b.dataset.copy);
      copy("value" in el && el.tagName !== "DIV" ? el.value : el.textContent);
    })
  );

  // ---------- open shared link (#CODE) ----------
  function openFromHash() {
    const code = normalizeCode(decodeURIComponent(location.hash.slice(1)));
    if (!isValidCode(code)) return;
    history.replaceState(null, "", location.pathname); // don't leave the code in the address bar
    showTab("receive");
    $("#app").scrollIntoView();
    codeInput.value = formatCode(code);
    $("#receive-result").hidden = true;
    $("#receive-form").hidden = false;
    receive(code);
  }
  window.addEventListener("hashchange", openFromHash);
  $("#year").textContent = new Date().getFullYear();
  updateCounts();
  openFromHash();
})();
