/* Markdown renderer with an allowlist HTML sanitizer.
 *
 * Model output may contain Markdown and raw HTML. Everything is rendered to an
 * HTML string, parsed in an inert document, and filtered through an allowlist
 * before it reaches the page: scripts, styles, frames, forms, event handlers,
 * and non-http(s) links are removed. Remote images are blocked so a report
 * cannot make the browser contact a third party.
 */
(function () {
  "use strict";

  const ALLOWED = new Set((
    "a abbr b blockquote br caption code dd del details dfn div dl dt em figcaption figure " +
    "h1 h2 h3 h4 h5 h6 hr i img input ins kbd li mark ol p pre q s samp small span strong " +
    "sub summary sup table tbody td tfoot th thead tr u ul var"
  ).split(" "));
  const DROP = new Set((
    "script style iframe frame frameset object embed form button textarea select option " +
    "link meta base svg math noscript template title head audio video canvas source track " +
    "portal dialog applet"
  ).split(" "));
  const KNOWN = new Set([...ALLOWED, ...DROP]);
  const BLOCK_HTML = new Set((
    "blockquote details div dl figure h1 h2 h3 h4 h5 h6 hr ol p pre table ul " +
    "script style iframe form section article header footer aside nav"
  ).split(" "));
  const SAFE_CLASS = /^(md-|code-|language-|task)[\w-]*$/;

  const esc = (s) => String(s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

  /* ------------------------------------------------------------- inline */

  function inline(text) {
    const slots = [];
    const keep = (html) => "\u0000" + (slots.push(html) - 1) + "\u0000";

    text = text.replace(/(`+)([^`]|[^`][\s\S]*?[^`])\1(?!`)/g, (m, ticks, code) => keep("<code>" + esc(code.trim()) + "</code>"));
    text = text.replace(/<(https?:\/\/[^\s<>]+)>/g, (m, url) => keep('<a href="' + esc(url) + '">' + esc(url) + "</a>"));
    // Keep real HTML tags for the sanitizer; escape anything tag-like but unknown
    // (for example Java generics such as List<String>).
    text = text.replace(/<\/?([a-zA-Z][a-zA-Z0-9-]*)\b[^<>]*>/g, (m, tag) => KNOWN.has(tag.toLowerCase()) ? keep(m) : m);
    text = text.replace(/<!--[\s\S]*?-->/g, "");

    text = esc(text);
    text = text.replace(/!\[([^\]]*)\]\(((?:[^()\s]|\([^()\s]*\))+)(?:\s+&quot;([^&]*)&quot;)?\)/g,
      (m, alt, src) => '<img alt="' + alt + '" src="' + src + '">');
    text = text.replace(/\[([^\]]+)\]\(((?:[^()\s]|\([^()\s]*\))+)(?:\s+&quot;([^&]*)&quot;)?\)/g,
      (m, label, href, title) => '<a href="' + href + '"' + (title ? ' title="' + title + '"' : "") + ">" + label + "</a>");
    text = text.replace(/(^|[\s(])(https?:\/\/[^\s<]+[^\s<.,;:!?)\]'"])/g, (m, pre, url) => pre + '<a href="' + url + '">' + url + "</a>");
    text = text.replace(/(\*\*|__)(?=\S)([\s\S]*?\S)\1/g, "<strong>$2</strong>");
    text = text.replace(/(^|[^\w*])\*(?=\S)([^*\n]*?\S)\*(?!\w)/g, "$1<em>$2</em>");
    text = text.replace(/(^|[^\w_])_(?=\S)([^_\n]*?\S)_(?!\w)/g, "$1<em>$2</em>");
    text = text.replace(/~~(?=\S)([\s\S]*?\S)~~/g, "<del>$1</del>");
    text = text.replace(/ {2,}\n/g, "<br>\n");

    return text.replace(/\u0000(\d+)\u0000/g, (m, n) => slots[Number(n)]);
  }

  /* ------------------------------------------------------------- blocks */

  const LIST_RE = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;
  const FENCE_RE = /^\s{0,3}(`{3,}|~{3,})\s*([\w+#.-]*)/;
  const HEADING_RE = /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/;
  const HR_RE = /^\s{0,3}([-*_])(\s*\1){2,}\s*$/;
  const TABLE_SEP_RE = /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$/;

  const leading = (line) => line.match(/^\s*/)[0].replace(/\t/g, "    ").length;

  function htmlBlockTag(line) {
    const m = line.match(/^\s{0,3}<\/?([a-zA-Z][\w-]*)[\s>\/]/) || line.match(/^\s{0,3}<\/?([a-zA-Z][\w-]*)$/);
    return m && BLOCK_HTML.has(m[1].toLowerCase()) ? m[1].toLowerCase() : null;
  }

  function isBlockStart(line, next) {
    return FENCE_RE.test(line) || HEADING_RE.test(line) || HR_RE.test(line) ||
      /^\s{0,3}>/.test(line) || LIST_RE.test(line) || htmlBlockTag(line) ||
      (line.includes("|") && next !== undefined && TABLE_SEP_RE.test(next) && next.includes("-"));
  }

  function splitRow(row) {
    let s = row.trim();
    if (s.startsWith("|")) s = s.slice(1);
    if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
    const cells = [];
    let cur = "", inCode = false;
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (ch === "\\" && s[i + 1] === "|") { cur += "|"; i++; continue; }
      if (ch === "`") inCode = !inCode;
      if (ch === "|" && !inCode) { cells.push(cur.trim()); cur = ""; continue; }
      cur += ch;
    }
    cells.push(cur.trim());
    return cells;
  }

  function codeBlock(code, lang) {
    lang = (lang || "").toLowerCase();
    return '<div class="code-block" data-lang="' + esc(lang) + '"><pre><code class="language-' +
      esc(lang || "text") + '">' + esc(code) + "</code></pre></div>";
  }

  function parseList(lines, i) {
    const first = lines[i].match(LIST_RE);
    const indent = leading(first[1]);
    const ordered = /\d/.test(first[2]);
    const start = ordered ? parseInt(first[2], 10) : 1;
    const items = [];
    let loose = false;

    while (i < lines.length) {
      const line = lines[i];
      const m = line.match(LIST_RE);
      if (m && leading(m[1]) === indent && /\d/.test(m[2]) === ordered) {
        items.push([m[3]]);
        i++;
        continue;
      }
      if (!line.trim()) {
        const next = lines[i + 1];
        if (next !== undefined && next.trim() && (leading(next) > indent ||
            ((next.match(LIST_RE) || [])[1] !== undefined && leading(next.match(LIST_RE)[1]) === indent))) {
          if (leading(next) <= indent) loose = true;
          items[items.length - 1].push("");
          i++;
          continue;
        }
        break;
      }
      if (leading(line) > indent && items.length) {
        items[items.length - 1].push(line.replace(/^\s+/, (ws) => " ".repeat(Math.max(0, leading(ws) - indent - 2))));
        i++;
        continue;
      }
      if (items.length && !m && !isBlockStart(line, lines[i + 1])) {
        items[items.length - 1].push(line.trim());
        i++;
        continue;
      }
      break;
    }

    const tag = ordered ? "ol" : "ul";
    const startAttr = ordered && start !== 1 ? ' start="' + start + '"' : "";
    const body = items.map((parts) => {
      let text = parts.join("\n");
      let prefix = "";
      const task = text.match(/^\[([ xX])\]\s+/);
      if (task) {
        prefix = '<input type="checkbox"' + (task[1] !== " " ? " checked" : "") + " disabled> ";
        text = text.slice(task[0].length);
      }
      let html = render(text);
      if (!loose) html = html.replace(/^<p>([\s\S]*?)<\/p>/, "$1");
      return "<li" + (task ? ' class="task"' : "") + ">" + prefix + html + "</li>";
    }).join("");
    return { html: "<" + tag + startAttr + ">" + body + "</" + tag + ">", next: i };
  }

  function render(src) {
    const lines = String(src || "").replace(/\r\n?/g, "\n").split("\n");
    const out = [];
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      let m;

      if ((m = line.match(FENCE_RE))) {
        const fence = m[1];
        const buf = [];
        i++;
        while (i < lines.length && !lines[i].trim().startsWith(fence)) buf.push(lines[i++]);
        i++;
        out.push(codeBlock(buf.join("\n"), m[2]));
        continue;
      }
      if (!line.trim()) { i++; continue; }

      if ((m = line.match(HEADING_RE))) {
        const level = m[1].length;
        out.push("<h" + level + ">" + inline(m[2]) + "</h" + level + ">");
        i++;
        continue;
      }
      if (HR_RE.test(line)) { out.push("<hr>"); i++; continue; }

      if (line.includes("|") && i + 1 < lines.length && TABLE_SEP_RE.test(lines[i + 1]) && lines[i + 1].includes("-")) {
        const head = splitRow(line);
        const aligns = splitRow(lines[i + 1]).map((c) =>
          c.startsWith(":") && c.endsWith(":") ? "center" : c.endsWith(":") ? "right" : c.startsWith(":") ? "left" : "");
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes("|")) rows.push(splitRow(lines[i++]));
        const cell = (tag, text, idx) => "<" + tag + (aligns[idx] ? ' align="' + aligns[idx] + '"' : "") + ">" + inline(text || "") + "</" + tag + ">";
        out.push('<div class="md-table"><table><thead><tr>' + head.map((c, idx) => cell("th", c, idx)).join("") +
          "</tr></thead><tbody>" + rows.map((r) => "<tr>" + head.map((_, idx) => cell("td", r[idx], idx)).join("") + "</tr>").join("") +
          "</tbody></table></div>");
        continue;
      }

      if (/^\s{0,3}>/.test(line)) {
        const buf = [];
        while (i < lines.length && lines[i].trim() && (/^\s{0,3}>/.test(lines[i]) || buf.length)) {
          if (!/^\s{0,3}>/.test(lines[i]) && isBlockStart(lines[i], lines[i + 1])) break;
          buf.push(lines[i++].replace(/^\s{0,3}>\s?/, ""));
        }
        out.push("<blockquote>" + render(buf.join("\n")) + "</blockquote>");
        continue;
      }

      if (LIST_RE.test(line)) {
        const list = parseList(lines, i);
        out.push(list.html);
        i = list.next;
        continue;
      }

      const blockTag = htmlBlockTag(line);
      if (blockTag) {
        const buf = [];
        if (["script", "style", "pre", "textarea"].includes(blockTag)) {
          // CommonMark HTML block type 1: ends at the closing tag, not a blank line.
          const close = new RegExp("</" + blockTag + ">", "i");
          while (i < lines.length) {
            const current = lines[i++];
            buf.push(current);
            if (close.test(current)) break;
          }
        } else {
          while (i < lines.length && lines[i].trim()) buf.push(lines[i++]);
        }
        out.push(buf.join("\n"));
        continue;
      }

      const buf = [];
      while (i < lines.length && lines[i].trim() && !(buf.length && isBlockStart(lines[i], lines[i + 1]))) buf.push(lines[i++]);
      out.push("<p>" + inline(buf.join("\n")) + "</p>");
    }
    return out.join("\n");
  }

  /* ---------------------------------------------------------- sanitizer */

  function attributeAllowed(tag, name, value) {
    const v = String(value).trim();
    if (name.startsWith("on")) return false;
    switch (name) {
      case "title": case "alt": return true;
      case "class": return v.split(/\s+/).every((c) => SAFE_CLASS.test(c));
      case "href": return tag === "a" && /^(https?:|mailto:|#)/i.test(v) && !/[\u0000-\u001f]/.test(v);
      case "src": return tag === "img" && /^data:image\/(png|gif|jpe?g|webp);base64,[a-z0-9+/=\s]+$/i.test(v);
      case "width": case "height": return tag === "img" && /^\d{1,4}$/.test(v);
      case "colspan": case "rowspan": return (tag === "td" || tag === "th") && /^\d{1,3}$/.test(v);
      case "align": return /^(left|right|center)$/i.test(v);
      case "open": return tag === "details";
      case "start": return tag === "ol" && /^\d{1,9}$/.test(v);
      case "type": return tag === "input" && v === "checkbox";
      case "checked": case "disabled": return tag === "input";
      case "data-lang": return tag === "div" && /^[\w+#.-]{0,32}$/.test(v);
      default: return false;
    }
  }

  function clean(node) {
    for (const child of Array.from(node.childNodes)) {
      if (child.nodeType === 3) continue;
      if (child.nodeType !== 1) { child.remove(); continue; }
      const tag = child.localName;
      if (DROP.has(tag)) { child.remove(); continue; }
      if (!ALLOWED.has(tag)) {
        clean(child);
        child.replaceWith(...Array.from(child.childNodes));
        continue;
      }
      for (const attr of Array.from(child.attributes)) {
        if (!attributeAllowed(tag, attr.name.toLowerCase(), attr.value)) child.removeAttribute(attr.name);
      }
      if (tag === "a") {
        if (!child.hasAttribute("href")) { clean(child); child.replaceWith(...Array.from(child.childNodes)); continue; }
        child.setAttribute("target", "_blank");
        child.setAttribute("rel", "noopener noreferrer nofollow");
      }
      if (tag === "img" && !child.hasAttribute("src")) {
        child.replaceWith(document.createTextNode("[image blocked: " + (child.getAttribute("alt") || "external image") + "]"));
        continue;
      }
      if (tag === "input") {
        if (child.getAttribute("type") !== "checkbox") { child.remove(); continue; }
        child.setAttribute("disabled", "");
      }
      clean(child);
    }
  }

  function sanitize(html) {
    const doc = new DOMParser().parseFromString("<!doctype html><body>" + html + "</body>", "text/html");
    clean(doc.body);
    const fragment = document.createDocumentFragment();
    for (const node of Array.from(doc.body.childNodes)) fragment.appendChild(document.importNode(node, true));
    return fragment;
  }

  window.MD = {
    toHtml: render,
    sanitize,
    renderInto(element, markdown) {
      element.replaceChildren(sanitize(render(markdown)));
    },
    escape: esc,
  };
})();
