/* A display of audit skills above the message box. It opens while the word being typed is a leading $name or -$name
   directive (the only place audit_skills.select reads them), filtered by what has been typed so far. It never changes
   the text by itself; clicking a skill fills that word in. Escape closes it. */
"use strict";
window.createSkillDisplay = function ({ el, input, anchor, loadSkills, backend, enabled = () => true }) {
  const DIRECTIVE = /^-?\$[a-z0-9-]*[,.:]?$/i;
  const box = el("div", "skill-display hidden");
  box.setAttribute("role", "listbox");
  box.setAttribute("aria-label", "Audit skills");
  anchor.append(box);
  let skills = null;
  let dismissed = "";

  // The directive word under the caret, if every word before it is also a directive (or a leading "use").
  function currentWord() {
    const before = input.value.slice(0, input.selectionStart);
    const words = before.split(/\s+/);
    const word = words.pop();
    const earlier = words.filter(Boolean);
    if (earlier[0] && earlier[0].toLowerCase() === "use") earlier.shift();
    if (!word.startsWith("$") && !word.startsWith("-$")) return null;
    if (!DIRECTIVE.test(word) || !earlier.every((w) => DIRECTIVE.test(w))) return null;
    return { word, start: before.length - word.length, hide: word.startsWith("-$"), query: word.replace(/^-?\$/, "").toLowerCase() };
  }

  function matches(query) {
    const fits = (skills || []).filter((s) => s.backends.includes(backend()));
    const hits = fits.filter((s) => s.name.includes(query) || s.description.toLowerCase().includes(query));
    return hits.sort((a, b) => Number(!a.name.startsWith(query)) - Number(!b.name.startsWith(query)));
  }

  function fill(current, skill) {
    const rest = input.value.slice(current.start + current.word.length).replace(/^\S*/, "");
    const word = (current.hide ? "-$" : "$") + skill.name;
    input.value = input.value.slice(0, current.start) + word + (rest.startsWith(" ") ? rest : " " + rest);
    const caret = current.start + word.length + 1;
    input.setSelectionRange(caret, caret);
    input.dispatchEvent(new Event("input"));
    input.focus();
    close();
  }

  function close() {
    box.classList.add("hidden");
  }

  async function update() {
    const current = currentWord();
    if (!enabled() || !current || input.disabled || dismissed === input.value) { close(); return; }
    if (skills === null) {
      skills = [];
      skills = await loadSkills().catch(() => []);
      if (!enabled()) { close(); return; }
    }
    const found = matches(current.query);
    box.replaceChildren(el("div", "skill-display-head",
      (current.hide ? "Hide a skill for this message" : "Skills") + " · " + found.length +
      (found.length === 1 ? " match" : " matches") + (current.query ? " for “" + current.query + "”" : "")));
    if (!found.length) box.append(el("div", "skill-display-empty", "No skill on this backend matches. It would be ignored."));
    let category = null;
    for (const skill of found) {
      if (skill.category !== category) {
        category = skill.category;
        box.append(el("div", "skill-display-category", category));
      }
      const item = el("button", "skill-display-item" + (skill.name === current.query ? " exact" : ""));
      item.type = "button";
      item.setAttribute("role", "option");
      const head = el("div", "skill-display-name");
      head.append(el("code", "skill-chip", (current.hide ? "-$" : "$") + skill.name));
      if (skill.name === current.query) head.append(el("span", "skill-display-ok", "✓ will be used"));
      item.append(head, el("div", "skill-display-desc", skill.automatic || skill.description));
      item.addEventListener("mousedown", (event) => { event.preventDefault(); fill(current, skill); });
      box.append(item);
    }
    box.classList.remove("hidden");
  }

  input.addEventListener("input", () => { dismissed = ""; update(); });
  input.addEventListener("click", update);
  input.addEventListener("keyup", (event) => { if (event.key.startsWith("Arrow")) update(); });
  input.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !box.classList.contains("hidden")) { dismissed = input.value; close(); }
  });
  input.addEventListener("blur", close);

  return { close, refresh: () => { skills = null; } };
};
