/* Audit skills in the Available tools panel, in the three categories the server sends (audit_skills.CATEGORIES):
   "Automatically included" (Hide puts -$name in the message box), "File-type triggered" (Use or Hide) and
   "Model-selected" (Use puts $name in the message box). Any skill can be included by hand with $name. */
"use strict";
window.createSkillsPanel = function ({ el, backend, useSkill }) {
  const BACKEND_NAMES = { static: "Scanners", rea: "REA", combined: "Combined" };
  const AUTOMATICALLY = "Automatically included";
  const CATEGORY_NOTES = {
    "Automatically included": "Included when the request and backend match. Hide (-$name) leaves one out for a single message.",
    "File-type triggered": "Selected automatically from the detected file type; for folders, the most common source types " +
      "come first. You can also include one by hand with $name.",
    "Model-selected": "Loaded with load_skill whenever the model decides it needs one. Start a message with $name to " +
      "include one yourself.",
  };

  function row(skill) {
    const fits = skill.backends.includes(backend());
    const automatic = skill.category === AUTOMATICALLY;
    const item = el("div", "skill-row" + (fits ? "" : " dim"));
    const text = el("div", "skill-text");
    const head = el("div", "skill-head");
    head.append(el("code", "skill-name", "$" + skill.name));
    for (const name of skill.backends) head.append(el("span", "badge info", BACKEND_NAMES[name] || name));
    text.append(head, el("div", "skill-desc", skill.description));
    if (automatic) text.append(el("div", "skill-needs", skill.automatic));
    if (skill.file_types) text.append(el("div", "skill-needs", "Automatic match for " + skill.file_types + "."));
    if (skill.requires_any.length) {
      text.append(el("div", "skill-needs", "Offered when one of these tools is available: " + skill.requires_any.join(", ")));
    }
    const directive = (automatic ? "-$" : "$") + skill.name;
    const button = el("button", "btn skill-use", automatic ? "Hide" : "Use");
    button.type = "button";
    button.title = !fits ? "Not offered on the selected backend"
      : automatic ? "Start the message with " + directive + " to leave this guide out for one message"
      : "Start the message with " + directive;
    button.disabled = !fits;
    button.addEventListener("click", () => useSkill(directive));
    item.append(text, button);
    if (skill.file_types) {
      const hide = el("button", "btn skill-use", "Hide");
      hide.type = "button";
      hide.disabled = !fits;
      hide.title = "Leave out $" + skill.name + " for this message";
      hide.addEventListener("click", () => useSkill("-$" + skill.name));
      item.append(hide);
    }
    return item;
  }

  // Category headings, then one box per backend group (none for automatic ones); returns nodes for the tools list.
  function render(skills) {
    if (!skills || !skills.length) return [];
    const nodes = [el("div", "tools-group", "Audit skills"),
      el("p", "tool-note skills-note", "Include any skill by hand: start a message with $name (for example " +
        "$python-analysis), or -$name to leave one out. Typing $ in the message box lists them. Guides give advice " +
        "only; they cannot add tools, approve rules or change the target.")];
    let category = null;
    let group = null;
    let box = null;
    for (const skill of skills) {
      if (skill.category !== category) {
        category = skill.category;
        group = null;
        box = null;
        const count = skills.filter((s) => s.category === category).length;
        nodes.push(el("div", "skill-category", category + " (" + count + ")"),
                   el("p", "tool-note skills-note", CATEGORY_NOTES[category] || ""));
      }
      const title = category === AUTOMATICALLY ? "" : skill.group;
      if (box === null || title !== group) {
        group = title;
        box = el("div", "skill-group");
        if (title) box.append(el("div", "skill-group-title", title));
        nodes.push(box);
      }
      box.append(row(skill));
    }
    return nodes;
  }

  return { render };
};
