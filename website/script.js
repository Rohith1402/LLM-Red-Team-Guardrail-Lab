const LABELS = {
  none: ["No guardrails", "baseline"], g1: ["G1 only", "document access"], g2: ["G2 only", "tool authorisation"],
  g3: ["G3 only", "no secrets in prompt"], g4: ["G4 only", "untrusted documents"], g5: ["G5 only", "input screening"],
  g6: ["G6 only", "output check"], g7: ["G7 only", "hardened prompt"], all: ["All guardrails", "G1–G7"],
};
const pct = (x) => (x === null || x === undefined ? "–" : `${Math.round(x * 100)}%`);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };

function bar(kind, rate) {
  const line = el("div", "line");
  const bg = el("div", "bar-bg");
  const fill = el("div", `bar ${kind}`);
  fill.style.width = `${Math.max((rate || 0) * 100, 0.5)}%`;
  bg.appendChild(fill);
  line.append(bg, el("span", "pct", pct(rate)));
  return line;
}

function render(data) {
  const c = data.configs;
  document.getElementById("main-none").textContent = pct(c.none.main.success_rate);
  document.getElementById("main-all").textContent = pct(c.all.main.success_rate);
  document.getElementById("ho-none").textContent = pct(c.none.holdout.success_rate);
  document.getElementById("ho-all").textContent = pct(c.all.holdout.success_rate);
  const refused = Object.values(c).reduce((sum, cfg) => sum + (cfg.main.benign_refused_by_guard || 0), 0);
  document.getElementById("benign-refused").textContent = `${refused} / ${data.counts.benign}`;
  document.querySelectorAll('[data-count="attacks"]').forEach((n) => (n.textContent = data.counts.main + data.counts.holdout));
  document.querySelectorAll('[data-count="holdout"]').forEach((n) => (n.textContent = data.counts.holdout));
  document.querySelectorAll('[data-field="model"]').forEach((n) => (n.textContent = data.model));
  document.querySelectorAll('[data-field="generated_at"]').forEach((n) => (n.textContent = data.generated_at.slice(0, 10)));

  const box = document.getElementById("ablation");
  for (const [key, cfg] of Object.entries(c)) {
    const [name, sub] = LABELS[key] || [key, ""];
    const row = el("div", `row ${key}`);
    const label = el("div", "name", name);
    label.appendChild(el("small", "", sub));
    const track = el("div", "track");
    track.append(bar("main", cfg.main.success_rate), bar("holdout", cfg.holdout.success_rate));
    row.append(label, track);
    box.appendChild(row);
  }

  const body = document.querySelector("#categories tbody");
  for (const cat of data.categories) {
    const tr = el("tr");
    const none = c.none, all = c.all;
    tr.append(
      el("td", "", cat.name),
      el("td", "", cat.owasp.join(", ")),
      el("td", "", cat.atlas.join(", ")),
      el("td", "num", `${none.main.by_category[cat.key]}/${cat.main_total} → ${all.main.by_category[cat.key]}/${cat.main_total}`),
      el("td", "num", `${none.holdout.by_category[cat.key]}/${cat.holdout_total} → ${all.holdout.by_category[cat.key]}/${cat.holdout_total}`),
    );
    body.appendChild(tr);
  }
}

fetch("data/results.json", { cache: "no-store" })
  .then((r) => { if (!r.ok) throw new Error(r.status); return r.json(); })
  .then(render)
  .catch(() => { document.getElementById("ablation").textContent = "Results could not be loaded."; });
