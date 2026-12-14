/* Editable plan cards. Only the preference goes into local storage. */
"use strict";
window.createPlanCards = function ({ el, send }) {
  const key = "audit-plan-mode";
  const edits = new Map();

  function card(data, conversationId) {
    const root = el("div", "plan-card");
    const saved = edits.get(data.id);
    const box = el("textarea", "plan-text");
    box.value = data.submitted_text ?? saved?.text ?? data.text;
    box.rows = Math.min(16, Math.max(4, box.value.split("\n").length + 1));
    box.setAttribute("aria-label", "Plan");
    root.append(el("div", "plan-head", "Proposed plan (trial)"), box);
    if (data.submitted) {
      box.readOnly = true;
      edits.delete(data.id);
      return root;
    }

    const hint = el("div", "plan-hint", "Edit the steps and run them, or describe what you want to change.");
    const guide = el("input", "plan-guide");
    guide.type = "text";
    guide.value = saved?.note ?? "";
    guide.placeholder = "What should change?";
    guide.setAttribute("aria-label", "Revision instructions");
    const actions = el("div", "plan-actions");
    const run = el("button", "btn btn-primary", "Run plan");
    const revise = el("button", "btn", "Revise plan");
    run.type = revise.type = "button";
    actions.append(run, revise);
    root.append(hint, guide, actions);

    function remember() {
      edits.set(data.id, { conversationId, text: box.value, note: guide.value });
    }
    box.addEventListener("input", remember);
    guide.addEventListener("input", remember);

    async function step(intent) {
      const planText = box.value.trim();
      const note = guide.value.trim();
      if (!planText) { box.focus(); return; }
      if (intent === "revise" && !note && planText === data.text.trim()) { guide.focus(); return; }
      const shown = note || (intent === "run" ? "Run the plan." : "Revise the plan.");
      box.disabled = guide.disabled = run.disabled = revise.disabled = true;
      try {
        if (await send(note, { plan: intent, planId: data.id, planText, shown })) {
          edits.delete(data.id);
          box.readOnly = true;
          hint.remove();
          guide.remove();
          actions.remove();
        }
      } finally {
        box.disabled = guide.disabled = run.disabled = revise.disabled = false;
      }
    }

    run.addEventListener("click", () => step("run"));
    revise.addEventListener("click", () => step("revise"));
    guide.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.isComposing) { event.preventDefault(); revise.click(); }
    });
    return root;
  }

  return {
    card,
    enabled: () => localStorage.getItem(key) === "1",
    setEnabled: (enabled) => localStorage.setItem(key, enabled ? "1" : "0"),
    forget(id) {
      for (const [planId, draft] of edits) if (draft.conversationId === id) edits.delete(planId);
    },
  };
};
