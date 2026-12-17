// Whitelist HTML sanitizer for rich text pasted from Word, Google Docs, web pages, etc.
// Keeps document formatting (headings, bold/italic, lists, tables, colours, fonts,
// alignment, links) and removes anything that could run code, load remote content
// or break the page layout.
//
// Untrusted HTML is parsed with DOMParser (an inert document: no scripts run and
// nothing loads), then rebuilt node by node with fresh elements, copying only
// allowed tags, attributes and CSS properties.

(function (global) {
  "use strict";

  // Tags kept as they are.
  const KEEP = new Set([
    "p", "div", "span", "br", "hr",
    "b", "strong", "i", "em", "u", "s", "strike", "del", "ins", "mark", "sub", "sup", "small",
    "code", "pre", "kbd", "blockquote",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "ul", "ol", "li", "dl", "dt", "dd",
    "a",
    "table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption", "colgroup", "col",
  ]);

  // Tags converted to another tag.
  const RENAME = { font: "span", center: "div", big: "span", tt: "code", article: "div", section: "div", header: "div", footer: "div", main: "div", aside: "div", nav: "div", figure: "div", figcaption: "div" };

  // Tags removed together with everything inside them.
  const DROP = new Set([
    "script", "style", "noscript", "template", "head", "title", "meta", "link", "base",
    "iframe", "frame", "frameset", "object", "embed", "applet", "param",
    "svg", "math", "canvas", "audio", "video", "img", "picture", "source", "track", "map", "area",
    "form", "input", "button", "select", "option", "optgroup", "textarea", "label", "fieldset", "datalist", "output",
    "xml", "dialog", "portal",
  ]);
  // Any other tag (o:p, w:sdt, custom elements, ...) is unwrapped: its children are kept.

  const TABLE_TAGS = new Set(["table", "td", "th", "tr", "col", "colgroup"]);

  // CSS longhand properties allowed in style="".
  const CSS_ALLOWED =
    /^(color|background-color|font-(family|size|style|weight|variant)|text-(align|decoration-line|decoration-style|decoration-color|indent|transform)|line-height|letter-spacing|word-spacing|vertical-align|white-space|list-style-type|direction|margin-(top|right|bottom|left)|padding-(top|right|bottom|left)|border-(top|right|bottom|left)-(width|style|color)|border-collapse|border-spacing)$/;
  const CSS_TABLE_ONLY = /^(width|min-width|height)$/;
  const CSS_BAD_VALUE = /url\s*\(|expression\s*\(|javascript:|vbscript:|\\|[<>]|@import|var\s*\(|attr\s*\(/i;

  const SAFE_URL = /^(https?:|mailto:)/i;
  const NUM = /^\d{1,4}%?$/;

  function cleanStyle(srcEl, dstEl, tag) {
    const st = srcEl.style;
    if (!st || !st.length) return;
    const out = [];
    for (let i = 0; i < st.length; i++) {
      const name = st[i];
      if (!CSS_ALLOWED.test(name) && !(TABLE_TAGS.has(tag) && CSS_TABLE_ONLY.test(name))) continue;
      const value = st.getPropertyValue(name).trim();
      if (!value || value.length > 200 || CSS_BAD_VALUE.test(value)) continue;
      if (/^(margin|text-indent|letter-spacing|word-spacing)/.test(name) && value.startsWith("-")) continue;
      out.push(`${name}: ${value}`);
    }
    if (out.length) dstEl.setAttribute("style", out.join("; "));
  }

  function copyAttrs(src, dst, tag) {
    const get = (n) => (src.getAttribute(n) || "").trim();

    const dir = get("dir").toLowerCase();
    if (dir === "ltr" || dir === "rtl" || dir === "auto") dst.setAttribute("dir", dir);

    const align = get("align").toLowerCase();
    if (["left", "right", "center", "justify"].includes(align)) dst.setAttribute("align", align);

    if (tag === "a") {
      const href = get("href");
      if (SAFE_URL.test(href)) {
        dst.setAttribute("href", href);
        dst.setAttribute("target", "_blank");
        dst.setAttribute("rel", "noopener noreferrer nofollow");
      }
      const title = get("title");
      if (title) dst.setAttribute("title", title.slice(0, 300));
    }

    if (tag === "td" || tag === "th") {
      for (const n of ["colspan", "rowspan"]) {
        const v = get(n);
        if (/^\d{1,3}$/.test(v)) dst.setAttribute(n, v);
      }
      const va = get("valign").toLowerCase();
      if (["top", "middle", "bottom", "baseline"].includes(va)) dst.setAttribute("valign", va);
    }

    if (tag === "ol") {
      const start = get("start");
      if (/^-?\d{1,6}$/.test(start)) dst.setAttribute("start", start);
      const type = get("type");
      if (/^[1aAiI]$/.test(type)) dst.setAttribute("type", type);
    }

    if (TABLE_TAGS.has(tag)) {
      for (const n of ["width", "height", "border", "cellpadding", "cellspacing", "span"]) {
        const v = get(n);
        if (NUM.test(v)) dst.setAttribute(n, v);
      }
    }
  }

  function fontToStyle(src, dst) {
    // <font color="red" face="Arial" size="4"> → inline style
    const styles = [];
    const color = (src.getAttribute("color") || "").trim();
    if (/^(#[0-9a-f]{3,8}|[a-z]{3,20})$/i.test(color)) styles.push(`color: ${color}`);
    const face = (src.getAttribute("face") || "").trim();
    if (face && !CSS_BAD_VALUE.test(face) && face.length < 100) styles.push(`font-family: ${face.replace(/[;"{}]/g, "")}`);
    const size = (src.getAttribute("size") || "").trim();
    const sizes = { 1: "x-small", 2: "small", 3: "medium", 4: "large", 5: "x-large", 6: "xx-large", 7: "xxx-large" };
    if (sizes[size]) styles.push(`font-size: ${sizes[size]}`);
    if (styles.length) {
      const prev = dst.getAttribute("style");
      dst.setAttribute("style", (prev ? prev + "; " : "") + styles.join("; "));
    }
  }

  function walk(src, dstParent, doc, depth) {
    if (depth > 60) return; // guard against absurd nesting
    for (const node of src.childNodes) {
      if (node.nodeType === 3) {
        dstParent.appendChild(doc.createTextNode(node.nodeValue));
        continue;
      }
      if (node.nodeType !== 1) continue; // comments, processing instructions, ...

      const raw = node.localName.toLowerCase();
      if (DROP.has(raw)) continue;
      const tag = KEEP.has(raw) ? raw : RENAME[raw];

      if (!tag) {
        walk(node, dstParent, doc, depth + 1); // unwrap unknown tag
        continue;
      }

      const el = doc.createElement(tag);
      cleanStyle(node, el, tag);
      copyAttrs(node, el, tag);
      if (raw === "font") fontToStyle(node, el);
      if (tag === "a" && !el.hasAttribute("href")) {
        walk(node, dstParent, doc, depth + 1); // unsafe or missing link target → plain text
        continue;
      }
      if (tag !== "br" && tag !== "hr" && tag !== "col") walk(node, el, doc, depth + 1);
      dstParent.appendChild(el);
    }
  }

  /** Returns a DocumentFragment (owned by `document`) with only safe content. */
  function sanitizeToFragment(html) {
    const parsed = new DOMParser().parseFromString(String(html || ""), "text/html");
    const frag = document.createDocumentFragment();
    if (parsed.body) walk(parsed.body, frag, document, 0);
    return frag;
  }

  /** Returns a safe HTML string. */
  function sanitize(html) {
    const box = document.createElement("div");
    box.appendChild(sanitizeToFragment(html));
    return box.innerHTML;
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  /** Plain text → paragraphs that keep line breaks. */
  function textToHtml(text) {
    return String(text)
      .split(/\r?\n\r?\n/)
      .map((para) => `<p>${escapeHtml(para).replace(/\r?\n/g, "<br>")}</p>`)
      .join("");
  }

  global.SendTextSanitizer = { sanitize, sanitizeToFragment, textToHtml, escapeHtml };
})(window);
