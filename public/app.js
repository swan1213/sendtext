(() => {
  "use strict";

  // ---------- constants ----------
  const ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // no 0/O/1/I — easy to read aloud
  const CODE_LEN = 8;
  const MAX_CHARS = 50000;
  const MAX_HTML_BYTES = 700 * 1024; // formatted HTML is much larger than the visible text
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
  function parsePayload(plain) {
    try {
      const o = JSON.parse(plain);
      if (o && o.v === 2 && typeof o.html === "string") return { html: sanitize(o.html), text: String(o.text || "") };
    } catch {}
    return { html: textToHtml(plain), text: plain };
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

  async function encrypt(code, text) {
    const key = await deriveKey(code);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(text));
    return { iv: toB64(iv), ct: toB64(ct) };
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
    const text = editorText();
    if (editorIsEmpty()) return toast("Write some text first", true);
    if (text.length > MAX_CHARS) return toast("Text is too long", true);
    const html = sanitize(sendText.innerHTML);
    const payload = JSON.stringify({ v: 2, html, text });
    if (new TextEncoder().encode(payload).length > MAX_HTML_BYTES) {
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

      let code, res, data;
      for (let attempt = 0; attempt < 5; attempt++) {
        code = randomCode();
        const [id, enc] = await Promise.all([lookupId(code), encrypt(code, payload)]);
        res = await fetch("api/messages", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id, ...enc, ttl, oneTime }),
        });
        data = await res.json().catch(() => ({}));
        if (res.status !== 409) break;
      }
      if (!res.ok) throw new Error(data.error || "Could not send message");

      const sent = load("sent");
      sent.unshift({ code, text, html, createdAt: data.createdAt, expiresAt: data.expiresAt, oneTime });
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
    }
  });

  $("#send-clear").addEventListener("click", () => {
    resetEditor();
    sendText.focus();
  });

  $("#send-another").addEventListener("click", () => {
    resetEditor();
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

      const { html, text } = parsePayload(await decrypt(code, data.iv, data.ct));
      currentReceived = { html, text: text || htmlToText(html) };

      const received = load("received").filter((r) => r.code !== code);
      received.unshift({ code, text: currentReceived.text, html, receivedAt: Date.now(), sentAt: data.createdAt });
      save("received", received);
      updateCounts();

      const note = $("#receive-note");
      note.classList.toggle("warn", data.oneTime);
      note.textContent = data.oneTime
        ? "This message was set to delete after the first read. It is now gone from the server (a copy is kept in your Received tab)."
        : `Sent ${fmtDate(data.createdAt)} · ${timeLeft(data.expiresAt)} on the server`;
      $("#receive-view").replaceChildren(sanitizeToFragment(html));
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

      const meta = document.createElement("div");
      meta.className = "h-meta";
      meta.textContent = kind === "sent" ? `Sent ${fmtDate(item.createdAt)}` : `Received ${fmtDate(item.receivedAt)}`;

      li.append(head, actions, preview, meta);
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
