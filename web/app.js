/* Chat front end for the local code-audit agent. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const icon = (paths, viewBox = "0 0 20 20") => {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", viewBox);
    svg.setAttribute("aria-hidden", "true");
    for (const d of [].concat(paths)) {
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    }
    return svg;
  };
  const ICONS = {
    shield: ["M10 2.2 4 4.5v4.7c0 4 2.6 7.1 6 8.1 3.4-1 6-4.1 6-8.1V4.5z", "m7.4 9.8 1.9 1.9 3.4-3.6"],
    tool: ["M12.3 3.2a3.6 3.6 0 0 0-4.6 4.6L3.4 12a1.6 1.6 0 1 0 2.3 2.3L10 10a3.6 3.6 0 0 0 4.6-4.6l-2 2-2-.6-.6-2z"],
    copy: ["M7 7h8.5v9.5H7z", "M4.5 13V3.5H13"],
    check: ["m4.5 10.5 3.5 3.5 7.5-8"],
    chevron: ["m8 5 5 5-5 5"],
    trash: ["M4 6h12M8 6V4h4v2M6 6l.7 10h6.6L14 6"],
    eye: ["M2.5 10s2.8-5 7.5-5 7.5 5 7.5 5-2.8 5-7.5 5-7.5-5-7.5-5z", "M10 12.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4z"],
    code: ["m7 6-4 4 4 4M13 6l4 4-4 4"],
    warn: ["M10 3 2.5 16.5h15z", "M10 8v4M10 14.5v.01"],
  };

  const state = {
    config: null,
    target: null,
    backend: "static",
    conversationId: null,
    conversation: null,
    streaming: null,
    turn: null,
  };

  /* ------------------------------------------------------------------ api */

  async function api(path, options = {}) {
    const headers = Object.assign({ "X-Agent-UI": "1" }, options.headers || {});
    const response = await fetch(path, Object.assign({}, options, { headers }));
    if (!response.ok) {
      let message = response.statusText;
      try { message = (await response.json()).error || message; } catch (_) { /* not JSON */ }
      throw new Error(message);
    }
    return response;
  }
  const postJson = (path, body, extra = {}) => api(path, Object.assign({
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  }, extra));

  let toastTimer = null;
  function toast(message) {
    const node = $("toast");
    node.textContent = message;
    node.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.add("hidden"), 3500);
  }

  async function copyText(text, button) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const area = el("textarea");
      area.value = text;
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    if (button) {
      const old = button.innerHTML;
      button.replaceChildren(icon(ICONS.check));
      if (button.dataset.label) button.append(" Copied");
      setTimeout(() => { button.innerHTML = old; }, 1200);
    }
  }

  /* ---------------------------------------------------------------- theme */

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("audit-theme", theme);
  }
  applyTheme(localStorage.getItem("audit-theme") ||
    (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));

  /* --------------------------------------------------------------- target */

  const extOf = (name) => (name.match(/\.([^.]+)$/) || [, ""])[1].slice(0, 4) || "dir";
  const formatSize = (bytes) => bytes == null ? "" :
    bytes < 1024 ? bytes + " B" : bytes < 1048576 ? (bytes / 1024).toFixed(1) + " KB" : (bytes / 1048576).toFixed(1) + " MB";

  function targetReady() {
    if (!state.target) return false;
    if (state.backend === "static") {
      return state.target.is_dir ? Boolean(state.target.repo && state.target.repo.files) : Boolean(state.target.language);
    }
    return Boolean(state.config && state.config.rea_installed);
  }

  function renderSelectedTarget() {
    const box = $("selectedTarget");
    const notice = $("setupNotice");
    const t = state.target;
    notice.classList.add("hidden");
    if (!t) {
      box.classList.add("hidden");
    } else {
      box.replaceChildren();
      box.classList.remove("hidden");
      box.append(el("div", "file-icon", t.is_dir ? "dir" : extOf(t.name)));
      const text = el("div", "st-text");
      text.append(el("div", "st-name", t.name));
      let kind = t.language ? t.language : "no scanner language";
      if (t.is_dir) {
        const repo = t.repo || { files: 0, languages: {} };
        const kinds = Object.entries(repo.languages || {}).slice(0, 6).map(([k, n]) => k + " " + n).join(", ");
        kind = "project · " + repo.files + " files" + (kinds ? " (" + kinds + ")" : "");
      }
      const meta = [kind, formatSize(t.size), t.kind === "path" ? t.path : "uploaded"]
        .filter(Boolean).join("  ·  ");
      text.append(el("div", "st-meta", meta));
      box.append(text);
      const remove = el("button", "icon-btn");
      remove.type = "button";
      remove.title = "Remove target";
      remove.append(icon(["M5 5l10 10M15 5 5 15"]));
      remove.addEventListener("click", () => { state.target = null; renderSelectedTarget(); });
      box.append(remove);

      if (state.backend === "static" && !t.is_dir && !t.language) {
        showNotice("The static scanners read source files (" + state.config.extensions.join(" ") + ") or whole project folders. Choose REA or Combined for binaries.");
      } else if (state.backend === "static" && t.is_dir && !(t.repo && t.repo.files)) {
        showNotice("This folder has no text files the scanners can read.");
      } else if (t.is_dir && t.repo) {
        const skipped = [];
        if (t.repo.skipped_large) skipped.push(t.repo.skipped_large + " over 1 MiB");
        if (t.repo.skipped_binary) skipped.push(t.repo.skipped_binary + " binary");
        if (t.repo.skipped_unreadable) skipped.push(t.repo.skipped_unreadable + " unreadable");
        if (skipped.length || t.repo.truncated) {
          showNotice("Some files will not be scanned: " + (skipped.join(", ") || "") + (t.repo.truncated ? (skipped.length ? "; " : "") + "the folder is very large, so file discovery stops early" : "") + ".");
        }
      }
    }
    if (state.config && !state.config.configured) {
      showNotice("No model is set up yet. Choose any OpenAI-compatible API to run analyses.", { label: "Open settings", run: openSettings });
    }
    if (state.backend !== "static" && state.config && !state.config.rea_installed) {
      showNotice("REA is not installed. Run setup_rea.ps1 in the project folder, or use Static scanners.");
    }
    updateComposer();
  }

  function showNotice(text, action) {
    const notice = $("setupNotice");
    notice.textContent = text;
    if (action) {
      const button = el("button", "btn", action.label);
      button.type = "button";
      button.addEventListener("click", action.run);
      notice.append(button);
    }
    notice.classList.remove("hidden");
  }

  async function uploadFile(file) {
    if (!file) return;
    if (state.config && file.size > state.config.max_upload_bytes) {
      toast("That file is too large.");
      return;
    }
    $("dzSub").textContent = "Uploading " + file.name + "...";
    try {
      const form = new FormData();
      form.append("file", file);
      const response = await api("/api/targets/upload", { method: "POST", body: form });
      state.target = await response.json();
      renderSelectedTarget();
      $("input").focus();
    } catch (error) {
      toast(error.message);
    } finally {
      $("dzSub").textContent = "Supported: " + (state.config ? state.config.extensions.join(" ") : "");
    }
  }

  async function usePath(path) {
    try {
      const response = await postJson("/api/targets/path", { path });
      state.target = await response.json();
      renderSelectedTarget();
      $("input").focus();
    } catch (error) {
      toast(error.message);
    }
  }

  function skillsMode() {
    return state.conversation ? state.conversation.skills_mode || "auto" : ($("skillsOff").checked ? "off" : "auto");
  }

  function setBackend(backend) {
    state.backend = backend;
    for (const button of $("backendPicker").querySelectorAll("button")) {
      button.setAttribute("aria-checked", String(button.dataset.backend === backend));
    }
    renderSelectedTarget();
  }

  /* ------------------------------------------------------------- composer */

  function updateComposer() {
    const input = $("input");
    const busy = Boolean(state.streaming);
    const ready = Boolean(state.conversationId) || targetReady();
    input.disabled = !ready || (state.config && !state.config.configured);
    input.placeholder = !ready ? "Choose a target to start" :
      state.conversationId ? "Ask a follow-up question" : "Ask the agent to analyze " + state.target.name;
    $("sendBtn").disabled = busy || input.disabled || !input.value.trim();
    $("sendBtn").classList.toggle("hidden", busy);
    $("stopBtn").classList.toggle("hidden", !busy);
    for (const s of document.querySelectorAll(".suggestion")) s.disabled = input.disabled || busy;
  }

  function autoGrow() {
    const input = $("input");
    input.style.height = "auto";
    input.style.height = Math.min(input.scrollHeight, 220) + "px";
  }

  /* ------------------------------------------------------------ rendering */

  const thread = () => $("thread");
  let stickToBottom = true;
  function scrollToBottom(force) {
    if (force || stickToBottom) thread().scrollTop = thread().scrollHeight;
  }

  function enhanceMarkdown(container) {
    for (const block of container.querySelectorAll(".code-block")) {
      if (block.querySelector(".code-toolbar")) continue;
      const lang = block.dataset.lang || "";
      const code = block.querySelector("code").textContent;
      const bar = el("div", "code-toolbar");
      bar.append(el("span", "code-lang", lang || "text"));
      if (["html", "htm", "xhtml", "svg"].includes(lang)) {
        const preview = el("button");
        preview.type = "button";
        preview.setAttribute("aria-pressed", "false");
        preview.append(icon(ICONS.eye), " Preview");
        preview.addEventListener("click", () => togglePreview(block, code, preview));
        bar.append(preview);
      }
      const copy = el("button");
      copy.type = "button";
      copy.dataset.label = "1";
      copy.append(icon(ICONS.copy), " Copy");
      copy.addEventListener("click", () => copyText(code, copy));
      bar.append(copy);
      block.prepend(bar);
    }
    for (const cell of container.querySelectorAll("td, th")) {
      const text = cell.textContent.trim().toUpperCase();
      if (["HIGH", "MEDIUM", "LOW"].includes(text) && cell.children.length === 0) {
        cell.replaceChildren(el("span", "sev " + text, text));
      }
    }
  }

  function togglePreview(block, code, button) {
    const existing = block.querySelector(".html-preview");
    if (existing) {
      existing.remove();
      block.querySelector(".preview-note")?.remove();
      block.querySelector("pre").classList.remove("hidden");
      button.setAttribute("aria-pressed", "false");
      return;
    }
    const frame = el("iframe", "html-preview");
    // No scripts, forms, or network access: sandbox with no permissions plus a strict CSP.
    frame.setAttribute("sandbox", "");
    frame.setAttribute("referrerpolicy", "no-referrer");
    frame.title = "HTML preview";
    frame.srcdoc = '<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" ' +
      "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:\">" +
      "<style>body{font:14px/1.5 system-ui,sans-serif;margin:12px;color:#1c1e24}</style>" + code;
    block.querySelector("pre").classList.add("hidden");
    block.append(frame, el("div", "preview-note", "Sandboxed preview: scripts, forms, and network requests are disabled."));
    button.setAttribute("aria-pressed", "true");
  }

  function renderMarkdown(node, text) {
    MD.renderInto(node, text);
    enhanceMarkdown(node);
  }

  function addUserMessage(text) {
    const row = el("div", "msg user");
    row.append(el("div", "bubble", text));
    $("messages").append(row);
    return row;
  }

  function startTurn() {
    const row = el("div", "msg assistant");
    const avatar = el("div", "avatar");
    avatar.append(icon(ICONS.shield));
    const body = el("div", "msg-body");
    const status = el("div", "status-line hidden");
    const dots = el("span", "typing");
    dots.append(el("span"), el("span"), el("span"));
    status.append(dots, el("span", "status-text", ""));
    body.append(status);
    row.append(avatar, body);
    $("messages").append(row);
    state.turn = { row, body, status, segment: null, tools: new Map(), approvals: new Map(), texts: [] };
    return state.turn;
  }

  function setStatus(text) {
    const turn = state.turn;
    if (!turn) return;
    turn.status.classList.toggle("hidden", !text);
    turn.status.querySelector(".status-text").textContent = text ? text + "..." : "";
    turn.body.append(turn.status); // keep the status line last
  }

  function segment() {
    const turn = state.turn;
    if (!turn.segment) {
      const node = el("div", "md");
      turn.body.insertBefore(node, turn.status);
      turn.segment = { node, text: "", frame: 0 };
    }
    return turn.segment;
  }

  // Some models (Gemma, DeepSeek-R1, Qwen) stream reasoning in <thought>/<think> tags; hide it, including an unfinished block.
  const stripThoughts = (text) => text.replace(/<(?:thought|think|thinking)>[\s\S]*?<\/(?:thought|think|thinking)>\s*/gi, "").replace(/<(?:thought|think|thinking)>[\s\S]*$/i, "");

  function appendToken(text) {
    const seg = segment();
    seg.text += text;
    seg.node.classList.add("streaming-cursor");
    if (!seg.frame) {
      seg.frame = requestAnimationFrame(() => {
        seg.frame = 0;
        renderMarkdown(seg.node, stripThoughts(seg.text));
        scrollToBottom();
      });
    }
  }

  function finishSegment(text, isFinal) {
    const turn = state.turn;
    const seg = turn.segment;
    const finalText = (text || "").trim() ? text : (seg ? seg.text : "");
    if (seg && seg.frame) cancelAnimationFrame(seg.frame);
    if (!finalText.trim()) {
      if (seg) seg.node.remove();
    } else {
      const target = seg || segment();
      target.text = finalText;
      target.node.classList.remove("streaming-cursor");
      if (!isFinal) target.node.classList.add("interim");
      renderMarkdown(target.node, finalText);
      turn.texts.push(finalText);
    }
    turn.segment = null;
  }

  /* ----------------------------------------------------------- tool cards */

  function argsSummary(args) {
    if (!args || typeof args !== "object") return "";
    const parts = [];
    for (const [key, value] of Object.entries(args)) {
      if (value === "" || value === null || value === undefined) continue;
      if (key === "custom_rule_yaml") { parts.push("custom rule"); continue; }
      parts.push(key + "=" + (typeof value === "string" ? value : JSON.stringify(value)));
    }
    return parts.join(", ");
  }

  // Skill lookups (audit_skills.helpers) get their own label, so each guide the model reads is easy to spot.
  const SKILL_TOOLS = { load_skill: "Skill", list_skills: "Skills listed" };

  function addToolCall(call) {
    const turn = state.turn;
    if (turn.segment) finishSegment("", false);
    const skillTool = SKILL_TOOLS[call.name];
    const card = el("div", "tool-card" + (skillTool ? " skill-card" : ""));
    const head = el("button", "tool-head");
    head.type = "button";
    const toolIcon = el("span", "tool-icon");
    toolIcon.append(icon(ICONS.tool));
    const stateNode = el("span", "tool-state");
    stateNode.append(el("span", "spinner"), "Running");
    const label = skillTool ? el("span", "tool-name", skillTool) : el("span", "tool-name", call.name || "tool");
    const args = call.name === "load_skill" ? el("code", "skill-chip", "$" + ((call.args && call.args.name) || "?"))
      : el("span", "tool-args", skillTool ? "" : argsSummary(call.args));
    head.append(toolIcon, label, args, stateNode, (() => { const c = icon(ICONS.chevron); c.classList.add("chev"); return c; })());
    head.addEventListener("click", () => card.classList.toggle("open"));
    const body = el("div", "tool-body");
    if (call.args && call.args.custom_rule_yaml) {
      body.append(el("div", "tool-summary", "Custom rule"), el("pre", "tool-raw", call.args.custom_rule_yaml));
    }
    card.append(head, body);
    turn.body.insertBefore(card, turn.status);
    turn.tools.set(call.id, { card, stateNode, body, name: call.name });
    scrollToBottom();
  }

  function parseFindings(text) {
    const lines = text.split("\n");
    const findings = [];
    const notes = [];
    let current = null;
    for (const line of lines) {
      const f = line.match(/^(?:file (.+?) \| )?line (\S+) \| rule (.+?) \| severity (HIGH|MEDIUM|LOW) \| (.*)$/);
      if (f) {
        current = { file: f[1] || "", line: f[2], rule: f[3], severity: f[4], message: f[5], source: [] };
        findings.push(current);
        continue;
      }
      // finding_context.source_context: a header line, then "    > 12 | code" (> marks the reported line).
      if (current && /^\s+source \(quoted from the file/.test(line)) continue;
      const s = line.match(/^\s+(>)?\s*(\d+) \|(?: (.*?))?( \[truncated\])?$/);
      if (s && current) {
        current.source.push({ n: s[2], reported: Boolean(s[1]), code: s[3] || "" });
        continue;
      }
      const u = line.match(/^\s+source unavailable: (.*)$/);
      if (u && current) { current.source.push({ note: u[1] }); continue; }
      if (line.trim()) notes.push(line);
    }
    return { findings, notes };
  }

  function renderToolResult(result) {
    const turn = state.turn;
    let entry = turn.tools.get(result.id);
    if (!entry) {
      addToolCall({ id: result.id, name: result.name, args: {} });
      entry = turn.tools.get(result.id);
    }
    const content = result.content || "";
    const { findings, notes } = parseFindings(content);
    entry.stateNode.replaceChildren();
    entry.stateNode.className = "tool-state " + (result.failed ? "fail" : "ok");

    if (result.failed) {
      entry.stateNode.append(icon(ICONS.warn), " Failed");
      entry.card.classList.add("open");
    } else if (entry.name === "load_skill" && /^\[load_skill\] unavailable/.test(content)) {
      entry.stateNode.className = "tool-state fail";
      entry.stateNode.append(icon(ICONS.warn), " Not available");
    } else if (SKILL_TOOLS[entry.name]) {
      entry.stateNode.append(icon(ICONS.check), entry.name === "load_skill" ? " Loaded" : " Done");
    } else if (findings.length) {
      const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 };
      findings.forEach((f) => counts[f.severity]++);
      const wrap = el("span", "sev-counts");
      for (const sev of ["HIGH", "MEDIUM", "LOW"]) if (counts[sev]) wrap.append(el("span", "sev " + sev, counts[sev] + " " + sev.toLowerCase()));
      entry.stateNode.append(wrap);
    } else {
      entry.stateNode.append(icon(ICONS.check), /No findings/i.test(content) ? " No findings" : " Done");
    }

    const body = entry.body;
    if (findings.length) {
      if (notes.length) body.append(el("div", "tool-summary", notes.join("  ")));
      for (const f of findings) {
        const box = el("div", "finding");
        const head = el("div", "finding-head");
        head.append(el("span", "sev " + f.severity, f.severity));
        if (f.file) head.append(el("span", "finding-file", f.file));
        head.append(el("span", "finding-line", "line " + f.line), el("span", "finding-rule", f.rule));
        box.append(head, el("div", "finding-msg", f.message));
        if (f.source.length) {
          const src = el("pre", "finding-src");
          for (const s of f.source) {
            if (s.note) { src.append(el("div", "src-note", s.note)); continue; }
            const row = el("div", "src-line" + (s.reported ? " reported" : ""));
            row.append(el("span", "src-no", s.n), el("span", "src-code", s.code));
            src.append(row);
          }
          box.append(src);
        }
        body.append(box);
      }
    } else {
      let pretty = content;
      try { pretty = JSON.stringify(JSON.parse(content), null, 2); } catch (_) { /* plain text */ }
      body.append(el("pre", "tool-raw", pretty || "(no output)"));
    }
    scrollToBottom();
  }

  /* ------------------------------------------------------------ approvals */

  function addApproval(data, live) {
    const turn = state.turn;
    if (turn.segment) finishSegment("", false);
    const card = el("div", "approval-card");
    const head = el("div", "approval-head");
    head.append(icon(ICONS.warn), "Approval needed: the agent wrote a custom scanner rule");
    const body = el("div", "approval-body");
    body.append(el("div", "", "Tool: " + data.tool + (data.parameters && data.parameters !== "(none)" ? "  ·  " + data.parameters : "")));
    body.append(el("pre", "", data.rule || ""));
    const actions = el("div", "approval-actions");
    if (live) {
      const approve = el("button", "btn btn-ok", "Approve and run");
      const reject = el("button", "btn btn-danger", "Reject");
      approve.type = reject.type = "button";
      const decide = async (approved) => {
        approve.disabled = reject.disabled = true;
        try {
          await postJson("/api/approvals", { id: data.id, approved });
        } catch (error) {
          toast(error.message);
        }
      };
      approve.addEventListener("click", () => decide(true));
      reject.addEventListener("click", () => decide(false));
      actions.append(approve, reject, el("span", "result", "Waiting for you (auto-rejects after " + Math.round((data.timeout || 300) / 60) + " min)"));
    }
    card.append(head, body, actions);
    turn.body.insertBefore(card, turn.status);
    turn.approvals.set(data.id, { card, actions });
    if (live) setStatus("Waiting for your approval");
    scrollToBottom(true);
  }

  function resolveApproval(data) {
    const entry = state.turn && state.turn.approvals.get(data.id);
    if (!entry) return;
    entry.actions.replaceChildren(el("span", "result " + (data.approved ? "ok" : "no"), data.approved ? "Approved" : "Rejected"));
  }

  /* --------------------------------------------------------------- events */

  function handleEvent(type, data, live) {
    switch (type) {
      case "conversation":
        state.conversationId = data.id;
        state.conversation = data;
        renderHeader();
        refreshConversations();
        break;
      case "user":
        if (!live) { addUserMessage(data.text); startTurn(); }
        break;
      case "status":
        if (live) setStatus(data.text);
        break;
      case "token":
        if (state.turn.segment === null) setStatus("");
        appendToken(data.text);
        break;
      case "message":
        finishSegment(data.text, data.final);
        break;
      case "tool_call":
        addToolCall(data);
        break;
      case "tool_result":
        renderToolResult(data);
        break;
      case "approval":
        addApproval(data, live);
        break;
      case "approval_result":
        resolveApproval(data);
        break;
      case "error": {
        if (state.turn.segment) finishSegment("", false);
        const card = el("div", "error-card", data.message);
        state.turn.body.insertBefore(card, state.turn.status);
        break;
      }
      case "handoff": {
        if (state.turn.segment) finishSegment("", false);
        const card = el("div", "handoff-card");
        const head = el("div", "handoff-head", "Context kept for your next message");
        const tools = (data.tools || []).join(", ");
        card.append(head, el("div", "handoff-body",
          data.results + " tool result" + (data.results === 1 ? "" : "s") + " from this turn" + (tools ? " (" + tools + ")" : "") +
          " are carried over, so the agent continues from here instead of starting again. Stopped because " + (data.reason || "the turn ended early.")));
        if (live) {
          const resume = el("button", "btn btn-primary", "Continue analysis");
          resume.type = "button";
          resume.addEventListener("click", () => {
            resume.disabled = true;
            send("Continue the analysis from where you stopped, using the results you already have, and then give the final report.",
                 { plan: null });
          });
          card.append(resume);
        }
        state.turn.body.insertBefore(card, state.turn.status);
        break;
      }
      case "skills": {
        // Guides already in this turn's prompt (automatic review rules, or $name); load_skill calls appear as cards.
        if (state.turn.segment) finishSegment("", false);
        const strip = el("div", "skills-strip");
        strip.append(el("span", "skills-strip-label", "Skills in the prompt:"));
        for (const skill of data.skills || []) {
          const chip = el("code", "skill-chip", "$" + skill.name);
          chip.title = skill.how === "automatic" ? "Added automatically for analysis" : "You asked for it with $" + skill.name;
          strip.append(chip, el("span", "skills-strip-how", skill.how === "automatic" ? "automatic" : "requested"));
        }
        state.turn.body.insertBefore(strip, state.turn.status);
        break;
      }
      case "plan":
        if (state.turn.segment) finishSegment("", false);
        state.turn.body.insertBefore(plans.card(data, state.conversationId), state.turn.status);
        break;
      case "context":
        $("contextMeter").textContent = "~" + Number(data.tokens).toLocaleString() + " tokens";
        $("contextMeter").title = Number(data.characters).toLocaleString() + " characters in context" + (data.model ? " · " + data.model : "");
        $("contextMeter").classList.remove("hidden");
        break;
      case "done":
        finishTurn();
        break;
    }
    scrollToBottom();
  }

  function finishTurn() {
    const turn = state.turn;
    if (!turn) return;
    if (turn.segment) finishSegment("", true);
    setStatus("");
    for (const entry of turn.tools.values()) {
      if (entry.stateNode.querySelector(".spinner")) {
        entry.stateNode.replaceChildren("Not completed");
        entry.stateNode.className = "tool-state fail";
      }
    }
    for (const entry of turn.approvals.values()) {
      if (entry.actions.querySelector("button")) entry.actions.replaceChildren(el("span", "result no", "Not answered"));
    }
    if (turn.texts.length && !turn.row.querySelector(".msg-actions")) {
      const actions = el("div", "msg-actions");
      const copy = el("button", "icon-btn");
      copy.type = "button";
      copy.title = "Copy report (Markdown)";
      copy.append(icon(ICONS.copy));
      const markdown = turn.texts[turn.texts.length - 1];
      copy.addEventListener("click", () => copyText(markdown, copy));
      actions.append(copy);
      turn.body.append(actions);
    }
    $("exportBtn").classList.remove("hidden");
  }

  const plans = window.createPlanCards({ el, send });

  function renderPlanChip() {
    $("planChip").classList.toggle("hidden", !plans.enabled());
  }

  /* ------------------------------------------------------------ streaming */

  // plan: "draft" | "revise" | "run" (plan mode, beta) or null for a normal turn.
  async function send(text, { plan = plans.enabled() ? "draft" : null, planText = "", planId = null, shown = text } = {}) {
    text = text.trim();
    shown = shown.trim();
    if (!shown || state.streaming) return;
    const firstMessage = !state.conversationId;
    if (firstMessage && !targetReady()) return;

    $("welcome").classList.add("hidden");
    addUserMessage(shown);
    startTurn();
    setStatus("Connecting");
    $("input").value = "";
    if (skillDisplay) skillDisplay.close();
    autoGrow();
    stickToBottom = true;
    scrollToBottom(true);

    const controller = new AbortController();
    state.streaming = controller;
    updateComposer();

    const payload = { message: text };
    if (plan) payload.plan = plan;
    if (planText) payload.plan_text = planText;
    if (planId) payload.plan_id = planId;
    if (firstMessage) {
      payload.target_id = state.target.id;
      payload.backend = state.backend;
      payload.skills_mode = skillsMode();
    } else {
      payload.conversation_id = state.conversationId;
    }

    let accepted = false;
    try {
      const response = await postJson("/api/chat", payload, { signal: controller.signal });
      accepted = true;
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let finished = false;
      while (!finished) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer = (buffer + decoder.decode(value, { stream: true })).replace(/\r\n/g, "\n");
        let index;
        while ((index = buffer.indexOf("\n\n")) >= 0) {
          const raw = buffer.slice(0, index);
          buffer = buffer.slice(index + 2);
          let type = "message";
          const data = [];
          for (const line of raw.split("\n")) {
            if (line.startsWith(":")) continue;
            if (line.startsWith("event:")) type = line.slice(6).trim();
            else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
          }
          if (!data.length) continue;
          let parsed;
          try { parsed = JSON.parse(data.join("\n")); } catch (_) { continue; }
          handleEvent(type, parsed, true);
          if (type === "done") finished = true;
        }
      }
      if (!finished) finishTurn();
    } catch (error) {
      if (error.name === "AbortError") {
        handleEvent("error", { message: "Stopped." }, true);
      } else {
        handleEvent("error", { message: error.message }, true);
      }
      finishTurn();
      if (firstMessage && !state.conversationId) {
        // The server rejected the request before creating a conversation.
        $("messages").replaceChildren();
        $("welcome").classList.remove("hidden");
        toast(error.message);
      }
    } finally {
      state.streaming = null;
      if (archState.view === "prompts") loadPrompts();
      updateComposer();
      refreshConversations();
      $("input").focus();
    }
    return accepted;
  }

  /* -------------------------------------------------------- conversations */

  function renderHeader() {
    const chip = $("targetChip");
    const conv = state.conversation;
    if (!conv || !conv.target) { chip.classList.add("hidden"); return; }
    chip.replaceChildren();
    chip.append(el("span", "file-icon", conv.target.is_dir ? "dir" : extOf(conv.target.name)), el("span", "tc-name", conv.target.name));
    if (conv.target.language) chip.append(el("span", "pill neutral", conv.target.language));
    chip.append(el("span", "pill", conv.backend === "static" ? "Static" : conv.backend === "rea" ? "REA" : "Combined"));
    if (conv.skills_mode === "off") chip.append(el("span", "pill neutral", "Skills off"));
    chip.classList.remove("hidden");
  }

  async function refreshConversations() {
    let items = [];
    try { items = await (await api("/api/conversations")).json(); } catch (_) { return; }
    const list = $("conversationList");
    list.replaceChildren();
    if (!items.length) {
      list.append(el("div", "empty-history", "No analyses yet."));
      return;
    }
    for (const item of items) {
      const row = el("div", "conversation-item" + (item.id === state.conversationId ? " active" : ""));
      row.tabIndex = 0;
      row.setAttribute("role", "button");
      const text = el("span", "ci-text");
      text.append(el("span", "ci-title", item.title));
      const when = new Date(item.created * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      text.append(el("span", "ci-meta", item.backend + "  ·  " + when));
      row.append(text);
      if (item.busy) row.append(el("span", "busy-dot"));
      const del = el("button", "icon-btn ci-delete");
      del.type = "button";
      del.title = "Delete";
      del.append(icon(ICONS.trash));
      del.addEventListener("click", async (event) => {
        event.stopPropagation();
        await api("/api/conversations/" + item.id, { method: "DELETE" });
        plans.forget(item.id);
        if (item.id === state.conversationId) newChat();
        refreshConversations();
      });
      row.append(del);
      const open = () => openConversation(item.id);
      row.addEventListener("click", open);
      row.addEventListener("keydown", (event) => { if (event.key === "Enter") open(); });
      list.append(row);
    }
  }

  async function openConversation(id) {
    if (archState.view !== "chat") setView("chat");
    if (state.streaming) { toast("Wait for the current analysis to finish, or stop it."); return; }
    let data;
    try { data = await (await api("/api/conversations/" + id)).json(); } catch (error) { toast(error.message); return; }
    state.conversationId = data.id;
    state.conversation = data;
    state.turn = null;
    skillDisplay?.close();
    $("welcome").classList.add("hidden");
    $("messages").replaceChildren();
    $("contextMeter").classList.add("hidden");
    for (const event of data.events) {
      const { type, ...rest } = event;
      if (type !== "user" && !state.turn) startTurn();
      handleEvent(type, rest, false);
      if (type === "context") finishTurn();
    }
    if (state.turn) finishTurn();
    renderHeader();
    refreshConversations();
    updateComposer();
    $("app").classList.remove("sidebar-open");
    scrollToBottom(true);
  }

  function newChat() {
    if (archState.view !== "chat") setView("chat");
    if (state.streaming) { toast("Wait for the current analysis to finish, or stop it."); return; }
    if (!state.target && state.conversation && state.conversation.target) {
      state.target = state.conversation.target;
      setBackend(state.conversation.backend);
    }
    state.conversationId = null;
    state.conversation = null;
    $("skillsPicker").querySelector('[value="auto"]').checked = true;
    skillDisplay?.close();
    state.turn = null;
    $("messages").replaceChildren();
    $("welcome").classList.remove("hidden");
    $("targetChip").classList.add("hidden");
    $("contextMeter").classList.add("hidden");
    $("exportBtn").classList.add("hidden");
    renderSelectedTarget();
    refreshConversations();
    $("app").classList.remove("sidebar-open");
  }

  /* --------------------------------------------------------------- export */

  async function exportHtml() {
    let css = "";
    try { css = await (await fetch("/static/app.css")).text(); } catch (_) { /* export without styles */ }
    const clone = $("messages").cloneNode(true);
    clone.querySelectorAll(".plan-text").forEach((box) => box.replaceWith(el("pre", "", box.value)));
    clone.querySelectorAll(".plan-guide, .plan-actions, .plan-hint").forEach((node) => node.remove());
    clone.querySelectorAll(".msg-actions, .code-toolbar button, .status-line, .approval-actions button, .html-preview, .preview-note").forEach((n) => n.remove());
    clone.querySelectorAll("pre.hidden").forEach((n) => n.classList.remove("hidden"));
    clone.querySelectorAll(".tool-card").forEach((n) => n.classList.add("open"));
    const conv = state.conversation || {};
    const title = "Security analysis" + (conv.target ? " - " + conv.target.name : "");
    const meta = [conv.target && conv.target.name, conv.backend, new Date().toLocaleString()].filter(Boolean).join("  ·  ");
    const html = "<!doctype html><html lang=\"en\" data-theme=\"light\"><head><meta charset=\"utf-8\">" +
      "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>" + MD.escape(title) + "</title>" +
      "<style>" + css + "\nbody{background:var(--bg)}.export-head{max-width:860px;margin:32px auto 0;padding:0 24px}" +
      ".export-head h1{margin:0 0 4px;font-size:24px}.export-head p{margin:0;color:var(--muted)}</style></head><body>" +
      "<header class=\"export-head\"><h1>" + MD.escape(title) + "</h1><p>" + MD.escape(meta) + "</p></header>" +
      "<div class=\"messages\">" + clone.innerHTML + "</div></body></html>";
    const url = URL.createObjectURL(new Blob([html], { type: "text/html" }));
    const link = el("a");
    link.href = url;
    link.download = "security-analysis-" + ((conv.target && conv.target.name) || "report").replace(/[^\w.-]+/g, "_") + ".html";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  /* ------------------------------------------------------------- settings */

  // Presets fill in the base URL only; the user always types the model name.
  const PROVIDERS = [
    { id: "custom", label: "Custom (OpenAI-compatible)", base: "" },
    { id: "openai", label: "OpenAI", base: "https://api.openai.com/v1" },
    { id: "openrouter", label: "OpenRouter", base: "https://openrouter.ai/api/v1" },
    { id: "deepseek", label: "DeepSeek", base: "https://api.deepseek.com/v1" },
    { id: "groq", label: "Groq", base: "https://api.groq.com/openai/v1" },
    { id: "together", label: "Together AI", base: "https://api.together.xyz/v1" },
    { id: "mistral", label: "Mistral", base: "https://api.mistral.ai/v1" },
    { id: "ollama", label: "Ollama (local, no key)", base: "http://localhost:11434/v1" },
    { id: "lmstudio", label: "LM Studio (local, no key)", base: "http://localhost:1234/v1" },
  ];
  const providerFor = (base) => PROVIDERS.find((p) => p.base && p.base === (base || "").replace(/\/+$/, "")) || PROVIDERS[0];
  const isLocalUrl = (url) => {
    try { return ["localhost", "127.0.0.1", "[::1]", "0.0.0.0"].includes(new URL(url).hostname); } catch (_) { return false; }
  };

  function settingsBody() {
    return {
      base_url: $("baseUrlInput").value.trim(),
      model: $("modelInput").value.trim(),
      api_key: $("apiKeyInput").value.trim(),
      clear_key: $("clearKey").checked,
    };
  }

  function showTestResult(kind, text) {
    const box = $("testResult");
    box.className = "test-result " + kind;
    box.textContent = text;
  }

  function updateKeyHint() {
    const saved = state.config;
    const local = isLocalUrl($("baseUrlInput").value.trim());
    const hint = $("keyHint");
    $("clearKeyRow").classList.toggle("hidden", !saved.has_key);
    if (saved.has_key) {
      hint.textContent = "Saved key " + saved.key_hint + ". Leave blank to keep it, or type a new one.";
      $("apiKeyInput").placeholder = "Leave blank to keep the saved key";
    } else {
      hint.textContent = local ? "Local servers usually need no key." : "Required for hosted providers.";
      $("apiKeyInput").placeholder = local ? "Optional" : "sk-...";
    }
  }

  function openSettings() {
    const cfg = state.config;
    const select = $("providerSelect");
    if (!select.options.length) {
      for (const p of PROVIDERS) select.append(new Option(p.label, p.id));
    }
    $("baseUrlInput").value = cfg.base_url || "";
    $("modelInput").value = cfg.model || "";
    $("apiKeyInput").value = "";
    $("apiKeyInput").disabled = false;
    $("apiKeyInput").type = "password";
    $("toggleKey").textContent = "Show";
    $("clearKey").checked = false;
    $("planModeInput").checked = plans.enabled();
    select.value = providerFor(cfg.base_url).id;
    $("modelHint").textContent = "";
    $("testResult").classList.add("hidden");
    if (!cfg.configured && cfg.problem && (cfg.model || cfg.has_key)) showTestResult("fail", cfg.problem);
    updateKeyHint();
    $("settingsDialog").showModal();
    (cfg.configured ? $("modelInput") : $("providerSelect")).focus();
  }

  function applyProvider() {
    const preset = PROVIDERS.find((p) => p.id === $("providerSelect").value);
    if (!preset || preset.id === "custom") { $("baseUrlInput").focus(); return; }
    $("baseUrlInput").value = preset.base;
    $("modelHint").textContent = "Enter the model name exactly as " + preset.label.split(" (")[0] +
      " lists it. It must support tool calling.";
    updateKeyHint();
    $("modelInput").focus();
  }

  async function testSettings() {
    showTestResult("pending", "Sending a test request...");
    $("testSettings").disabled = true;
    try {
      const result = await (await postJson("/api/settings/test", settingsBody())).json();
      if (result.ok) {
        showTestResult("ok", "Connected to " + result.model + " in " + result.latency_ms + " ms. Tool calling is accepted.");
      } else {
        showTestResult("fail", result.error);
      }
    } catch (error) {
      showTestResult("fail", error.message);
    } finally {
      $("testSettings").disabled = false;
    }
  }

  async function saveSettings() {
    $("saveSettings").disabled = true;
    try {
      const saved = await (await postJson("/api/settings", settingsBody())).json();
      plans.setEnabled($("planModeInput").checked);
      renderPlanChip();
      Object.assign(state.config, saved);
      $("settingsDialog").close();
      renderModelLine();
      renderSelectedTarget();
      toast("Model settings saved.");
    } catch (error) {
      showTestResult("fail", error.message);
    } finally {
      $("saveSettings").disabled = false;
    }
  }

  function renderModelLine() {
    const line = $("modelLine");
    const cfg = state.config;
    line.classList.toggle("unset", !cfg.configured);
    line.textContent = cfg.configured ? "Model: " + cfg.model : "Set up a model";
    let host = "";
    try { host = new URL(cfg.base_url).host; } catch (_) { /* invalid URL */ }
    line.title = cfg.configured ? cfg.model + " via " + host + " (click to change)" : "Choose an OpenAI-compatible API";
  }

  function bindSettings() {
    $("settingsBtn").addEventListener("click", openSettings);
    $("modelLine").addEventListener("click", openSettings);
    $("settingsClose").addEventListener("click", () => $("settingsDialog").close());
    $("settingsCancel").addEventListener("click", () => $("settingsDialog").close());
    $("providerSelect").addEventListener("change", applyProvider);
    $("baseUrlInput").addEventListener("input", () => {
      $("providerSelect").value = providerFor($("baseUrlInput").value).id;
      if ($("providerSelect").value === "custom") $("modelHint").textContent = "";
      updateKeyHint();
    });
    $("toggleKey").addEventListener("click", () => {
      const input = $("apiKeyInput");
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      $("toggleKey").textContent = show ? "Hide" : "Show";
      $("toggleKey").setAttribute("aria-pressed", String(show));
    });
    $("clearKey").addEventListener("change", () => {
      $("apiKeyInput").disabled = $("clearKey").checked;
      if ($("clearKey").checked) $("apiKeyInput").value = "";
    });
    $("testSettings").addEventListener("click", testSettings);
    $("settingsForm").addEventListener("submit", (event) => { event.preventDefault(); saveSettings(); });
  }

  /* --------------------------------------------------------------- prompts */

  const promptsState = { data: null, tab: "prompt", focusTool: null };

  function promptsQuery() {
    if (state.conversationId) return "?conversation_id=" + encodeURIComponent(state.conversationId);
    if (state.target) return "?target_id=" + encodeURIComponent(state.target.id) + "&backend=" + encodeURIComponent(state.backend) + "&skills_mode=" + skillsMode();
    return null;
  }

  function setPromptsTab(tab) {
    promptsState.tab = tab;
    for (const button of $("promptsTabs").querySelectorAll("button")) button.setAttribute("aria-checked", String(button.dataset.tab === tab));
    renderPrompts();
  }

  function stageCard(stage, number) {
    const card = el("button", "flow-stage k-" + stage.kind);
    card.type = "button";
    const head = el("div", "flow-head");
    head.append(el("span", "flow-num", String(number).padStart(2, "0")), el("span", "flow-title", stage.title), el("span", "flow-summary", stage.summary));
    card.append(head);
    const details = el("ul", "flow-details");
    for (const line of stage.details) details.append(el("li", "", line));
    card.append(details);
    if (stage.links.length) {
      const links = el("div", "flow-links");
      for (const link of stage.links) {
        const button = el("span", "btn", link === "prompt" ? "Open system prompt" : "Open tool definitions");
        button.addEventListener("click", (event) => { event.stopPropagation(); setPromptsTab(link); });
        links.append(button);
      }
      card.append(links);
    }
    card.addEventListener("click", () => card.classList.toggle("open"));
    return card;
  }

  function renderFlow(body, data) {
    body.append(el("p", "tool-note", "How this target's run flows, with its real tools, limits and timeouts. Click a stage for details. The Architecture tab shows the overall system."));
    const flow = el("div", "flow");
    const loopIds = new Set(["loop", "guard", "scanners", "rea"]);
    let loop = null;
    data.stages.forEach((stage, index) => {
      const card = stageCard(stage, index + 1);
      if (loopIds.has(stage.id)) {
        if (!loop) {
          flow.append(el("div", "flow-arrow", "↓"));
          loop = el("div", "flow-loop");
          loop.append(el("div", "flow-loop-label", "↻ Repeats each tool round until the model answers (max " + data.stats.max_tool_rounds + ")"));
          flow.append(loop);
        } else {
          loop.append(el("div", "flow-arrow", "↓"));
        }
        loop.append(card);
        return;
      }
      if (index > 0) flow.append(el("div", "flow-arrow", "↓"));
      flow.append(card);
    });
    body.append(flow);
  }

  function renderPromptText(body, data) {
    const actions = el("div", "prompt-actions");
    const copyAll = el("button", "btn", "Copy full prompt");
    copyAll.type = "button";
    copyAll.addEventListener("click", () => copyText(data.prompt, copyAll));
    actions.append(copyAll, el("span", "tool-note", data.stats.characters.toLocaleString() + " characters, about " + data.stats.tokens.toLocaleString() + " tokens. Sent as the system message before your conversation."));
    body.append(actions);
    for (const section of data.sections) {
      if (!section.text) continue;
      const box = el("details", "prompt-section");
      if (section.id === "core") box.open = true;
      const summary = el("summary");
      summary.append(el("span", "ps-title", section.title), el("span", "ps-source", section.source), el("span", "ps-size", section.text.length.toLocaleString() + " chars"));
      box.append(summary, el("pre", "", section.text));
      body.append(box);
    }
  }

  function renderModelTools(body, data) {
    body.append(el("p", "tool-note", "Each tool is sent to the model with this description and argument schema. Target paths are never in a schema: the client fills them in."));
    for (const tool of data.tools) {
      const box = el("div", "tool-view");
      box.id = "model-tool-" + tool.name;
      if (tool.name === promptsState.focusTool) box.classList.add("highlight");
      const head = el("div", "tool-view-head");
      head.append(el("span", "tv-name", tool.name), el("span", "badge info", tool.kind));
      const copy = el("button", "btn", "Copy");
      copy.type = "button";
      copy.style.marginLeft = "auto";
      const json = JSON.stringify({ name: tool.name, description: tool.description, parameters: tool.schema }, null, 2);
      copy.addEventListener("click", () => copyText(json, copy));
      head.append(copy);
      box.append(head, el("div", "tv-label", "Description"), el("pre", "", tool.description), el("div", "tv-label", "Argument schema"), el("pre", "", JSON.stringify(tool.schema, null, 2)));
      body.append(box);
    }
    if (promptsState.focusTool) {
      const focus = promptsState.focusTool;
      setTimeout(() => { const target = $("model-tool-" + focus); if (target) target.scrollIntoView({ block: "start" }); }, 50);
    }
  }

  function renderTrace(body, data) {
    if (!data.conversation) {
      body.append(el("div", "empty-state", "Start or open a conversation to see what the agent did, step by step."));
      return;
    }
    const events = data.conversation.trace;
    if (!events.length) { body.append(el("div", "empty-state", "Nothing has happened in this conversation yet.")); return; }
    for (const event of events) {
      let kind = event.type, text = "", cls = "t-" + event.type;
      if (event.type === "user" || event.type === "plan") text = event.text;
      else if (event.type === "tool_call") text = event.name + "(" + JSON.stringify(event.args || {}) + ")";
      else if (event.type === "tool_result") {
        text = event.name + ": " + (event.content || "").split("\n").slice(0, 3).join("\n");
        if (event.failed) cls = "t-fail";
      } else if (event.type === "approval") text = "approval requested for a custom " + event.tool + " rule";
      else if (event.type === "approval_result") text = event.approved ? "approved" : "rejected";
      else if (event.type === "message") {
        if (!event.text) continue;
        kind = event.final ? "answer" : "model";
        text = event.text.length > 400 ? event.text.slice(0, 400) + "..." : event.text;
      } else if (event.type === "error") { text = event.message; cls = "t-fail"; }
      const row = el("div", "trace-item " + cls);
      row.append(el("span", "tr-kind", kind), el("span", "tr-text", text));
      body.append(row);
    }
  }

  function renderPrompts() {
    const body = $("promptsBody");
    const data = promptsState.data;
    if (!data) return;
    body.replaceChildren();
    if (promptsState.tab === "flow") renderFlow(body, data);
    else if (promptsState.tab === "prompt") renderPromptText(body, data);
    else if (promptsState.tab === "tools") renderModelTools(body, data);
    else renderTrace(body, data);
  }

  async function loadPrompts(tab, focusTool) {
    if (tab) promptsState.tab = tab;
    promptsState.focusTool = focusTool || null;
    for (const button of $("promptsTabs").querySelectorAll("button")) button.setAttribute("aria-checked", String(button.dataset.tab === promptsState.tab));
    const meta = $("promptsMeta");
    const body = $("promptsBody");
    meta.replaceChildren();
    const query = promptsQuery();
    if (!query) {
      promptsState.data = null;
      body.replaceChildren(el("div", "empty-state", "Choose a target in the Chat tab (or open a conversation) to see the prompt the agent will send for it."));
      return;
    }
    body.replaceChildren(el("div", "tools-loading", "Loading..."));
    try {
      promptsState.data = await (await api("/api/pipeline" + query)).json();
    } catch (error) {
      body.replaceChildren(el("div", "error-card", error.message + (error.message === "Not Found" ? " (the server is older than this page; restart start_ui.cmd)" : "")));
      return;
    }
    const data = promptsState.data;
    meta.append(el("span", "badge " + (data.mode === "sent" ? "ok" : "info"), data.mode === "sent" ? "Exactly what was sent on the latest turn" : "Preview of a standard run"));
    meta.append(el("span", "", (data.target.is_dir ? "Project " : "File ") + data.target.name + "  ·  " + data.backend + " backend  ·  " + data.model.name + " via " + data.model.host));
    renderPrompts();
  }

  function bindPrompts() {
    for (const button of $("promptsTabs").querySelectorAll("button")) button.addEventListener("click", () => setPromptsTab(button.dataset.tab));
    $("promptsRefresh").addEventListener("click", () => loadPrompts());
  }

  /* ------------------------------------------------------ stale-server check */

  async function checkServerVersion() {
    let message = "";
    try {
      const response = await fetch("/api/version", { cache: "no-store" });
      if (!response.ok) message = "The server is running an older version than this page.";
      else {
        const data = await response.json();
        if (!("stale" in data)) message = "The server is running an older version than this page.";
        else if (data.stale) message = "The code on disk changed after the server started.";
      }
    } catch (_) {
      message = "The server is not responding.";
    }
    const banner = $("staleBanner");
    banner.textContent = message ? message + " Close its window and start start_ui.cmd again, then reload this page." : "";
    banner.classList.toggle("hidden", !message);
  }

  /* --------------------------------------------------------- architecture */

  const archState = { data: null, open: new Set(), view: "chat" };
  const ARCH_KINDS = [["ui", "Your browser", "#8b95a7"], ["server", "Local server", "var(--low)"], ["agent", "Agent", "var(--accent)"],
    ["external", "Outside this PC", "var(--medium)"], ["guard", "Guard", "var(--high)"], ["mcp", "MCP server", "var(--ok)"], ["output", "Results", "#b678e8"]];

  function setView(view, options = {}) {
    archState.view = view;
    for (const button of $("viewTabs").querySelectorAll("button")) button.setAttribute("aria-checked", String(button.dataset.view === view));
    $("archView").classList.toggle("hidden", view !== "architecture");
    $("promptsView").classList.toggle("hidden", view !== "prompts");
    $("thread").classList.toggle("hidden", view !== "chat");
    document.querySelector(".composer-wrap").classList.toggle("hidden", view !== "chat");
    if (view === "architecture") loadArchitecture();
    if (view === "prompts") loadPrompts(options.tab, options.focusTool);
  }

  async function loadArchitecture() {
    try {
      archState.data = await (await api("/api/architecture")).json();
    } catch (error) {
      $("archDiagram").replaceChildren(el("div", "error-card", "Could not load the architecture: " + error.message));
      return;
    }
    renderArchitecture();
  }

  function statusLine(status) {
    const line = el("div", "arch-status");
    line.append(el("span", "sdot " + status.state), el("span", "", status.text));
    return line;
  }

  function archNode(node) {
    const box = el("div", "arch-node k-" + node.kind + (archState.open.has(node.id) ? " open" : ""));
    const head = el("button", "arch-head");
    head.type = "button";
    head.setAttribute("aria-expanded", String(archState.open.has(node.id)));
    const text = el("div", "arch-head-text");
    const title = el("div", "arch-title", node.title);
    if (node.kind === "external") title.append(el("span", "outside-badge", "outside this PC"));
    text.append(title, el("div", "arch-subtitle", node.subtitle), statusLine(node.status));
    const chev = icon(ICONS.chevron);
    chev.classList.add("chev");
    head.append(text, chev);
    head.addEventListener("click", () => {
      if (archState.open.has(node.id)) archState.open.delete(node.id); else archState.open.add(node.id);
      box.classList.toggle("open");
      head.setAttribute("aria-expanded", String(box.classList.contains("open")));
    });
    box.append(head);

    if (node.children && node.children.length) {
      const chips = el("div", "arch-chips");
      for (const child of node.children) {
        const chip = el("span", "arch-chip");
        chip.append(el("span", "sdot " + child.status.state), document.createTextNode(child.title));
        chips.append(chip);
      }
      box.append(chips);
    }

    const body = el("div", "arch-body");
    body.append(el("p", "arch-summary", node.summary));
    const list = el("ul");
    for (const line of node.details) list.append(el("li", "", line));
    body.append(list);
    if (node.children && node.children.length) {
      const children = el("div", "arch-children");
      for (const child of node.children) {
        const item = el("details", "arch-child");
        const summary = el("summary");
        summary.append(el("span", "sdot " + child.status.state), el("span", "ch-title", child.title), el("span", "ch-status", child.status.text));
        item.append(summary);
        if (child.detail) item.append(el("p", "", child.detail));
        if (child.items) {
          const items = el("ul", "arch-child-items");
          for (const text of child.items) items.append(el("li", "", text));
          item.append(items);
        }
        children.append(item);
      }
      body.append(children);
    }
    const files = el("div", "arch-files");
    files.append(el("span", "arch-subtitle", "Files:"));
    for (const file of node.files) files.append(el("code", "", file));
    body.append(files);
    box.append(body);
    return box;
  }

  function renderArchitecture() {
    const data = archState.data;
    if (!data) return;
    const legend = $("archLegend");
    legend.replaceChildren();
    for (const [, label, color] of ARCH_KINDS) {
      const item = el("span", "lg");
      const swatch = el("span", "sw");
      swatch.style.background = color;
      item.append(swatch, document.createTextNode(label));
      legend.append(item);
    }
    for (const [state, label] of [["ok", "ready"], ["missing", "missing or not set up"], ["info", "information"]]) {
      const item = el("span", "lg");
      item.append(el("span", "dot sdot " + state), document.createTextNode(label));
      legend.append(item);
    }

    const diagram = $("archDiagram");
    diagram.replaceChildren();
    data.layers.forEach((layer) => {
      const section = el("section", "arch-layer");
      section.append(el("div", "arch-layer-title", layer.title));
      if (layer.id === "agent") section.append(el("div", "arch-layer-note", "↻ the agent, guard and tool providers repeat each tool round"));
      const nodes = el("div", "arch-nodes");
      for (const node of layer.nodes) nodes.append(archNode(node));
      section.append(nodes);
      diagram.append(section);
      if (layer.connector) {
        const connector = el("div", "arch-connector");
        connector.append(el("span", "line"), el("span", "label", layer.connector), el("span", "line"), el("span", "head", "▼"));
        diagram.append(connector);
      }
    });
  }

  function bindArchitecture() {
    for (const button of $("viewTabs").querySelectorAll("button")) button.addEventListener("click", () => setView(button.dataset.view));
    $("archExpand").addEventListener("click", () => {
      if (!archState.data) return;
      for (const layer of archState.data.layers) for (const node of layer.nodes) archState.open.add(node.id);
      renderArchitecture();
    });
    $("archCollapse").addEventListener("click", () => { archState.open.clear(); renderArchitecture(); });
  }

  /* -------------------------------------------------------------- engines */

  const ENGINE_STATE = {
    configured: ["ok", "Configured"],
    missing: ["info", "Not installed"],
    problem: ["no", "Needs attention"],
  };
  const REA_STATE = { available: ["ok", "REA: ready"], unavailable: ["no", "REA: not ready"] };

  function engineRows(engines, readiness) {
    const verdicts = {};
    for (const provider of (readiness && readiness.providers) || []) verdicts[provider.id] = provider;
    const table = el("div", "engine-rows");
    for (const engine of engines) {
      const row = el("div", "engine-row");
      const head = el("div", "engine-head");
      head.append(el("span", "engine-name", engine.title));
      const [cls, label] = ENGINE_STATE[engine.state] || ["info", engine.state];
      head.append(el("span", "badge " + cls, label));
      const verdict = verdicts[engine.id];
      if (verdict) {
        const [vcls, vlabel] = REA_STATE[verdict.status] || ["info", "REA: " + verdict.status];
        const badge = el("span", "badge " + vcls, vlabel + (verdict.version && verdict.status === "available" ? " (" + verdict.version + ")" : ""));
        if (verdict.reason) badge.title = verdict.reason;
        head.append(badge);
      }
      head.append(el("span", "engine-license", engine.license));
      row.append(head, el("div", "engine-gives", "Gives: " + engine.gives));
      let detail = engine.detail;
      if (verdict && verdict.status !== "available" && verdict.reason) detail += " REA says: " + verdict.reason;
      row.append(el("div", "engine-detail", detail));
      if (engine.state !== "configured") row.append(el("div", "engine-setup", "Setup: " + engine.setup));
      table.append(row);
    }
    return table;
  }

  function engineForm(payload, onSaved) {
    const details = el("details", "engine-config");
    details.append(el("summary", "", "Configure engine paths"));
    const form = el("form", "engine-form");
    const fields = {};
    const keys = ["GHIDRA_INSTALL_DIR", "JAVA_HOME", "REA_IDA_MCP_CONFIG", "REA_RIZIN_COMMAND", "REA_OBJDUMP_COMMAND", "REA_JADX_MCP_JAR", "REA_GHIDRA_STARTUP_TIMEOUT_MS"];
    for (const key of keys) {
      const label = el("label", "field");
      label.append(el("span", "field-label", payload.labels[key] || key));
      const input = el("input");
      input.type = "text";
      input.spellcheck = false;
      input.value = payload.settings[key] || "";
      const effective = payload.effective[key];
      input.placeholder = effective && !payload.settings[key] ? "Detected: " + effective : key;
      fields[key] = input;
      label.append(input);
      form.append(label);
    }
    const providerLabel = el("label", "field");
    providerLabel.append(el("span", "field-label", payload.labels.REA_ANALYSIS_PROVIDER));
    const select = el("select");
    for (const id of payload.providers) select.append(new Option(id || "Automatic", id));
    select.value = payload.settings.REA_ANALYSIS_PROVIDER || "";
    fields.REA_ANALYSIS_PROVIDER = select;
    providerLabel.append(select);
    form.append(providerLabel);

    const result = el("div", "test-result hidden");
    const actions = el("div", "settings-actions");
    const save = el("button", "btn btn-primary", "Save engine paths");
    save.type = "submit";
    actions.append(el("span", "topbar-spacer"), save);
    form.append(result, el("p", "settings-note", "Saved to rea_engines.txt in the project folder. Leave a field empty to use auto-detection. Restart a running analysis to apply changes."), actions);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      save.disabled = true;
      const settings = {};
      for (const [key, input] of Object.entries(fields)) settings[key] = input.value.trim();
      try {
        const saved = await (await postJson("/api/rea/engines", { settings })).json();
        toast("Engine paths saved.");
        onSaved(saved);
      } catch (error) {
        result.className = "test-result fail";
        result.textContent = error.message;
      } finally {
        save.disabled = false;
      }
    });
    details.append(form);
    return details;
  }

  function enginesSection(engines) {
    const section = el("section", "engines");
    const head = el("div", "engines-head");
    head.append(el("h3", "", "Engines"));
    const check = el("button", "btn", "Check with REA");
    check.type = "button";
    check.title = "Start REA briefly and ask which engines it can use";
    const install = el("button", "btn btn-primary hidden", "Install Ghidra + JADX");
    install.type = "button";
    const buttons = el("div", "engines-buttons");
    buttons.append(install, check);
    head.append(buttons);
    section.append(head);
    const progress = el("div", "install-progress hidden");
    section.append(progress);
    let missing = [];
    let lastPayload = null;
    section.append(el("p", "tool-note", "REA's built-in inspection (imports, exports, resources, strings, JavaScript, .NET) works without any engine. Decompiling native code needs Ghidra or IDA Pro; Android APKs need JADX. Click Install to add Ghidra and JADX (about 590 MB, SHA-256 checked, kept in the project folder), or double-click install_engines.cmd."));
    let rows = engineRows(engines, null);
    section.append(rows);
    let form = null;

    const render = (payload) => {
      lastPayload = payload;
      missing = payload.engines.filter((e) => ["ghidra", "jadx"].includes(e.id) && e.state !== "configured").map((e) => e.id);
      install.textContent = missing.length === 2 ? "Install Ghidra + JADX" : "Install " + missing.map((id) => id === "ghidra" ? "Ghidra" : "JADX").join(" + ");
      install.classList.toggle("hidden", !missing.length || !payload.rea_installed);
      const next = engineRows(payload.engines, payload.readiness);
      rows.replaceWith(next);
      rows = next;
      const nextForm = engineForm(payload, render);
      if (form) form.replaceWith(nextForm); else section.append(nextForm);
      form = nextForm;
    };

    api("/api/rea/engines").then((r) => r.json()).then(render).catch(() => { /* table above still shows local status */ });

    const showProgress = (job) => {
      progress.classList.remove("hidden");
      progress.replaceChildren();
      const title = el("div", "install-title", job.running ? (job.dry_run ? "Checking: " : "Installing: ") + (job.step || "starting") : (job.exit_code === 0 ? (job.dry_run ? "Dry run finished" : "Installed") : "Installation stopped"));
      progress.append(title);
      if (job.progress) {
        const bar = el("div", "install-bar");
        const fill = el("div", "install-fill");
        fill.style.width = Math.max(2, job.progress.percent) + "%";
        bar.append(fill);
        progress.append(bar, el("div", "install-sub", job.progress.file + ": " + job.progress.done_mb + " of " + (job.progress.total_mb || "?") + " MB (" + job.progress.percent + "%)"));
      }
      if (!job.running && job.message) {
        progress.append(el("div", "test-result " + (job.exit_code === 0 ? "ok" : "fail"), job.message));
      }
      const log = el("pre", "install-log", job.log.slice(-8).join("\n"));
      progress.append(log);
      if (job.running) {
        const cancel = el("button", "btn btn-danger", "Cancel");
        cancel.type = "button";
        cancel.addEventListener("click", async () => {
          cancel.disabled = true;
          try { await postJson("/api/rea/engines/install/cancel", {}); } catch (error) { toast(error.message); }
        });
        progress.append(cancel);
      }
    };

    const poll = async () => {
      let job;
      try { job = await (await api("/api/rea/engines/install")).json(); } catch (_) { return; }
      if (!job.started) return;
      showProgress(job);
      install.disabled = job.running;
      if (job.running) {
        setTimeout(poll, 1500);
      } else {
        try { render(await (await api("/api/rea/engines")).json()); } catch (_) { /* keep the old table */ }
        if (job.exit_code === 0) toast("Engines installed. Click Check with REA to confirm.");
      }
    };
    poll();  // resume showing an install that is already running

    install.addEventListener("click", async () => {
      const sizes = { ghidra: 545, jadx: 41 };
      const needsJdk = lastPayload && lastPayload.jdk && !lastPayload.jdk.ok;
      const total = missing.reduce((sum, id) => sum + sizes[id], 0) + (needsJdk ? 200 : 0);
      let names = missing.map((id) => id === "ghidra" ? "Ghidra 12.1" : "JADX 0.7.1").join(" and ");
      if (needsJdk) names += ", plus a portable JDK 21 (no JDK was found on this PC)";
      if (!confirm("Download and install " + names + " (about " + total + " MB) into the project's .rea-engines folder?\n\nEvery file is checked against its SHA-256. Nothing is installed system-wide.")) return;
      install.disabled = true;
      try {
        showProgress(await (await postJson("/api/rea/engines/install", { engines: missing })).json());
        setTimeout(poll, 1000);
      } catch (error) {
        install.disabled = false;
        toast(error.message);
      }
    });
    check.addEventListener("click", async () => {
      check.disabled = true;
      check.textContent = "Checking...";
      try {
        render(await (await postJson("/api/rea/engines/check", {})).json());
      } catch (error) {
        toast(error.message);
      } finally {
        check.disabled = false;
        check.textContent = "Check with REA";
      }
    });
    return section;
  }

  /* ---------------------------------------------------------------- tools */

  function currentTargetQuery() {
    if (state.conversationId) return "?conversation_id=" + encodeURIComponent(state.conversationId);
    if (state.target) return "?target_id=" + encodeURIComponent(state.target.id);
    return "";
  }

  function useExample(text) {
    const input = $("input");
    input.value = text;
    autoGrow();
    updateComposer();
    $("toolsDialog").close();
    if (input.disabled) {
      toast("Choose a target first. The example is waiting in the message box.");
    } else {
      input.focus();
    }
  }

  // Skills are leading $name directives (audit_skills.select), so a chosen one goes in front of what is typed.
  // directive is "$name" (include) or "-$name" (hide for this message); either replaces the other for that guide.
  function useSkill(directive) {
    const name = directive.replace(/^-?\$/, "");
    const rest = $("input").value.split(/\s+/)
      .filter((word) => word && word !== "$" + name && word !== "-$" + name).join(" ");
    useExample(directive + " " + rest);
  }

  let skillDisplay = null;   // the $skill display above the message box (skill_display.js), set up with the composer

  const skillsPanel = window.createSkillsPanel({
    el, useSkill, backend: () => (state.conversation && state.conversation.backend) || state.backend,
  });

  function toolCard(tool) {
    const card = el("article", "tool-entry" + (tool.applies === false || !tool.available ? " dim" : ""));
    const head = el("div", "tool-entry-head");
    head.append(el("span", "tool-entry-title", tool.title), el("span", "badge info", tool.category));
    head.append(el("span", "badge " + (tool.available ? "ok" : "no"), tool.available ? tool.availability : "Not installed"));
    if (tool.applies === true) head.append(el("span", "badge fit", "Fits this target: " + tool.applies_note));
    else if (tool.applies === false) head.append(el("span", "badge info", "Not for this target: " + tool.applies_note));
    else if (tool.applies_note) head.append(el("span", "badge info", tool.applies_note));
    card.append(head);
    card.append(el("p", "", tool.purpose));

    const dl = el("dl");
    const row = (label, value) => {
      if (!value || (Array.isArray(value) && !value.length)) return;
      dl.append(el("dt", "", label));
      const dd = el("dd");
      if (value instanceof Node) dd.append(value); else dd.textContent = value;
      dl.append(dd);
    };
    row("Good for", tool.when);
    row("Not for", tool.not_for);
    if (tool.file_languages.length) row("Single files", tool.file_languages.join(", "));
    row(tool.file_languages.length ? "In projects" : "Reads", tool.project_files);
    if (tool.options.length) {
      const list = el("div");
      for (const option of tool.options) {
        const line = el("div");
        line.append(el("span", "opt", option.name + (option.choices ? " (" + option.choices.join(" | ") + ")" : "")));
        const description = option.description || "";
        if (description) line.append(el("span", "opt-desc", " - " + description));
        list.append(line);
      }
      row("Options", list);
    }
    if (!tool.available) row("Setup", tool.availability);
    card.append(dl);
    if (tool.notes) card.append(el("p", "tool-note", tool.notes));

    {
      const modelName = tool.name === "rea" ? "rea_call_tool" : tool.name;
      const link = el("button", "link-btn tool-model-link", tool.name === "rea" ? "What the model sees for REA (rea_list_tools, rea_call_tool)" : "What the model sees for this tool");
      link.type = "button";
      link.addEventListener("click", () => {
        if (tool.name === "rea" && state.backend === "static" && !state.conversationId) { toast("Choose the REA or Combined backend to include REA's tools."); return; }
        if (!state.conversationId && !state.target) { toast("Choose a target first."); return; }
        $("toolsDialog").close();
        setView("prompts", { tab: "tools", focusTool: modelName });
      });
      card.append(link);
    }
    if (tool.engines) card.append(enginesSection(tool.engines));
    if (tool.examples.length) {
      const examples = el("div", "examples");
      for (const text of tool.examples) {
        const button = el("button", "example", text);
        button.type = "button";
        button.title = "Put this in the message box";
        button.addEventListener("click", () => useExample(text));
        examples.append(button);
      }
      card.append(examples);
    }
    return card;
  }

  async function openTools() {
    const list = $("toolsList");
    list.replaceChildren(el("div", "tools-loading", "Loading tools..."));
    $("toolsTarget").classList.add("hidden");
    if (!$("toolsDialog").open) $("toolsDialog").showModal();
    let data;
    try {
      data = await (await api("/api/tools" + currentTargetQuery())).json();
    } catch (error) {
      list.replaceChildren(el("div", "error-card", "Could not load the tool list: " + error.message));
      return;
    }
    if (data.target) {
      const t = data.target;
      const what = t.is_dir ? "project folder " + t.name + " (" + ((t.repo && t.repo.files) || 0) + " files)" : t.name;
      $("toolsTarget").textContent = "Showing which tools fit: " + what;
      $("toolsTarget").classList.remove("hidden");
    }
    list.replaceChildren();
    let group = null;
    for (const tool of data.tools) {
      if (tool.group !== group) {
        group = tool.group;
        list.append(el("div", "tools-group", group));
      }
      list.append(toolCard(tool));
    }
    if (skillsMode() === "auto") list.append(...skillsPanel.render(data.skills));
    else list.append(el("p", "tool-note", "Skills are off for this chat. Analysis tools remain available."));
  }

  function bindTools() {
    for (const id of ["toolsBtn", "toolsTopBtn", "toolsLink"]) $(id).addEventListener("click", openTools);
    $("toolsClose").addEventListener("click", () => $("toolsDialog").close());
    $("toolsDialog").addEventListener("click", (event) => { if (event.target === $("toolsDialog")) $("toolsDialog").close(); });
  }

  /* ----------------------------------------------------------------- init */

  async function init() {
    try {
      state.config = await (await api("/api/config")).json();
    } catch (error) {
      toast("Could not reach the agent server: " + error.message);
      return;
    }
    renderModelLine();
    bindSettings();
    bindTools();
    bindArchitecture();
    bindPrompts();
    checkServerVersion();
    setInterval(checkServerVersion, 60000);
    $("dzSub").textContent = "Supported: " + state.config.extensions.join(" ");
    for (const button of $("backendPicker").querySelectorAll("button")) {
      if (button.dataset.backend !== "static" && !state.config.rea_installed) {
        button.title = "REA is not installed (run setup_rea.ps1)";
      }
      button.addEventListener("click", () => setBackend(button.dataset.backend));
    }

    $("skillsPicker").addEventListener("change", () => skillDisplay?.close());
    const dropzone = $("dropzone");
    const fileInput = $("fileInput");
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); fileInput.click(); } });
    fileInput.addEventListener("change", () => { uploadFile(fileInput.files[0]); fileInput.value = ""; });
    dropzone.addEventListener("dragover", (event) => { event.preventDefault(); dropzone.classList.add("dragging"); });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragging"));
    dropzone.addEventListener("drop", (event) => {
      event.preventDefault();
      dropzone.classList.remove("dragging");
      uploadFile(event.dataTransfer.files[0]);
    });
    $("pathForm").addEventListener("submit", (event) => {
      event.preventDefault();
      const value = $("pathInput").value.trim();
      if (value) usePath(value);
    });

    for (const suggestion of document.querySelectorAll(".suggestion")) {
      suggestion.addEventListener("click", () => send(suggestion.dataset.prompt));
    }

    renderPlanChip();
    const input = $("input");
    input.addEventListener("input", () => { autoGrow(); updateComposer(); });
    skillDisplay = window.createSkillDisplay({
      el, input, anchor: $("composer"),
      enabled: () => skillsMode() === "auto",
      loadSkills: async () => (await (await api("/api/tools" + currentTargetQuery())).json()).skills || [],
      backend: () => (state.conversation && state.conversation.backend) || state.backend,
    });
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
        event.preventDefault();
        send(input.value);
      }
    });
    $("composer").addEventListener("submit", (event) => { event.preventDefault(); send(input.value); });
    $("stopBtn").addEventListener("click", () => state.streaming && state.streaming.abort());
    $("newChat").addEventListener("click", newChat);
    $("exportBtn").addEventListener("click", exportHtml);
    $("themeToggle").addEventListener("click", () =>
      applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));
    $("menuToggle").addEventListener("click", () => $("app").classList.toggle("sidebar-open"));
    thread().addEventListener("scroll", () => {
      const t = thread();
      stickToBottom = t.scrollHeight - t.scrollTop - t.clientHeight < 80;
    });

    renderSelectedTarget();
    refreshConversations();
    if (!state.config.configured) openSettings();
  }

  init();
})();
