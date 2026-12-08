// Warded website: page behaviour. Works without the 3D scene; the scene
// (ward.js) reads window.WARD_STATE every frame.
(() => {
  "use strict";

  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const S = (window.WARD_STATE = { stage: "hero", verdict: null, hover: null, scrollV: 0 });

  // ---------------------------------------------------------- WebGL fallback
  const gl = (() => {
    try {
      const c = document.createElement("canvas");
      return !!(c.getContext("webgl2") || c.getContext("webgl"));
    } catch (e) { return false; }
  })();
  if (!gl) document.documentElement.classList.add("no-webgl");
  // If the module or the model never arrives (offline CDN, blocked script), show the Blender still.
  setTimeout(() => { if (!window.WARD_READY) document.documentElement.classList.add("no-webgl"); }, 9000);

  // ---------------------------------------------------------- opening titles (once per session)
  const root = document.documentElement;
  const intro = document.getElementById("intro");
  let seen = false;
  try { seen = sessionStorage.getItem("ward-intro") === "1"; } catch (e) { /* private mode: play it */ }
  const atTop = scrollY < 40 && !location.hash;
  if (gl && !reduce && !seen && atTop) {
    root.classList.add("intro-on");
    S.stage = "intro";
    S.lock = true;
    const timers = [];
    const finish = () => {
      timers.forEach(clearTimeout);
      S.lock = false;
      onScroll();
      root.classList.remove("intro-on");
      intro.remove();
      try { sessionStorage.setItem("ward-intro", "1"); } catch (e) { /* ignore */ }
    };
    const run = () => {
      if (intro.classList.contains("run")) return;
      intro.classList.add("run");
      timers.push(setTimeout(() => { S.lock = false; S.stage = "hero"; }, 4700)); // the camera starts its dolly as the black lifts
      timers.push(setTimeout(finish, 7400));
    };
    addEventListener("ward-ready", run, { once: true });
    if (window.WARD_READY || window.WARD_FAILED) run();
    timers.push(setTimeout(run, 5000)); // never hold the page hostage to the 3D
    document.getElementById("skip").addEventListener("click", finish);
    addEventListener("keydown", (e) => { if (e.key === "Escape") finish(); }, { once: true });
    addEventListener("wheel", () => { if (intro.classList.contains("run")) finish(); }, { once: true, passive: true });
  } else {
    intro.remove();
  }

  // ---------------------------------------------------------- reveal on scroll
  const rv = document.querySelectorAll(".rv");
  if (reduce || !("IntersectionObserver" in window)) {
    rv.forEach((el) => el.classList.add("in"));
  } else {
    const io = new IntersectionObserver((entries) => {
      for (const e of entries) if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); }
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
    rv.forEach((el) => io.observe(el));
  }

  // ---------------------------------------------------------- manifesto, word by word
  const man = document.getElementById("manifesto");
  const words = [];
  for (const node of [...man.childNodes]) {
    const key = node.nodeType === 1;
    const parts = node.textContent.split(/(\s+)/);
    const frag = document.createDocumentFragment();
    for (const p of parts) {
      if (!p) continue;
      if (/^\s+$/.test(p)) { frag.append(p); continue; }
      const s = document.createElement("span");
      s.className = "w" + (key ? " k" : "");
      s.textContent = p;
      words.push(s);
      frag.append(s);
    }
    node.replaceWith(frag);
  }

  // ---------------------------------------------------------- stages + scroll
  const stageEls = [...document.querySelectorAll("[data-stage]")];
  const steps = [...document.querySelectorAll(".step")];
  let lastY = scrollY;

  function onScroll() {
    if (S.lock) return;
    const vh = innerHeight;
    const mid = vh * 0.5;
    let stage = "hero";
    for (const el of stageEls) {
      const r = el.getBoundingClientRect();
      if (r.top <= mid && r.bottom >= mid) stage = el.dataset.stage; // later (deeper) elements win
    }
    S.stage = stage;
    for (const st of steps) st.classList.toggle("on", st.dataset.stage === stage);

    const r = man.getBoundingClientRect();
    const p = Math.min(1, Math.max(0, (vh * 0.82 - r.top) / (r.height + vh * 0.32)));
    const n = reduce ? words.length : Math.round(p * words.length);
    words.forEach((w, i) => w.classList.toggle("on", i < n));

    S.scrollV += scrollY - lastY;
    lastY = scrollY;
  }
  addEventListener("scroll", onScroll, { passive: true });
  addEventListener("resize", onScroll);
  onScroll();

  // ---------------------------------------------------------- verdict cards drive the scene
  document.querySelectorAll("[data-verdict]").forEach((el) => {
    el.addEventListener("pointerenter", () => (S.hover = el.dataset.verdict));
    el.addEventListener("pointerleave", () => (S.hover = null));
  });

  // ---------------------------------------------------------- playground
  // A small model of RFC-0004 §8.8–9.3 for one scenario: Alice consents
  // through her agent (one delegation link, check "status"), Bob consents himself.
  const A = "did:key:z6Mk…Alice", B = "did:key:z6Mk…Bob", G = "did:key:z6Mk…Agent";
  const form = document.getElementById("bundle");
  const $ = (id) => document.getElementById(id);

  function verify(f) {
    const at = f.late ? "2027-09-01T12:00:00Z" : "2026-12-08T12:00:00Z";
    const out = {
      verdict: null, error: null, agreement_id: null, version_id: null, state: null,
      missing_consents: null, window: null, key_revocation: "unsupported",
      delegation_revocation: null, authority: null,
    };
    let why;

    // INVALID: the first failing step wins (C2 before C13 before C14).
    const invalid = f.tamper ? ["E_WRONG_AGREEMENT", "The text changed, so its content-derived version id changed. Both consents still name the old version: a signature never moves to new text."]
      : f.scope ? ["E_SCOPE", "The agent consented beyond what Alice delegated. Authority can narrow at each hop, never grow."]
      : f.revoked ? ["E_REVOKED", "Alice revoked the delegation her agent relied on. The consent is void, and it stays void whatever later evidence arrives."]
      : null;
    if (invalid) {
      out.verdict = "INVALID";
      out.error = invalid[0];
      return { out, why: invalid[1], at, exit: 1, scene: "invalid" };
    }

    const notes = [];
    const aliceCounted = !f.stale;
    if (!aliceCounted) notes.push("E_REVOCATION_STALE"); // C15, noted while reading the agent's consent
    const missing = [!aliceCounted && A, f.nobob && B].filter(Boolean);
    out.agreement_id = out.version_id = "sha256:4f1c…a07e";
    out.state = missing.length ? "PROPOSED" : "ACCEPTED";
    out.missing_consents = missing;
    if (missing.length) notes.push("E_CONSENT_MISSING"); // R3
    out.delegation_revocation = aliceCounted ? "fresh" : "none";
    out.authority = aliceCounted
      ? [{ participant: A, signer: G, chain: ["sha256:d1e9…77c2"], status_times: ["2026-12-08T09:00:00Z"] }]
      : [];

    if (notes.length) {
      out.verdict = "INDETERMINATE";
      out.error = notes[0];
      why = f.stale
        ? "No revocation status recent enough to rule out a revocation, so Alice's consent is not counted. Nothing is wrong yet: fresher evidence may settle it."
        : "Every participant must consent. The agreement stays PROPOSED until Bob signs; nothing is wrong with what is there.";
      if (f.stale && f.nobob) why = "Two gaps, no defect: Alice's delegation has no fresh status and Bob has not signed. The first noted reason is reported.";
      return { out, why, at, exit: 2, scene: "indet" };
    }

    out.verdict = "VALID";
    out.window = f.late ? "AFTER_VALIDITY" : "WITHIN_VALIDITY";
    why = f.late
      ? "Still VALID: the agreement was established. The window says it has ended; whether to act on it now is the resource owner's decision."
      : "Every required consent is counted, the agent's authority is in scope and fresh, and every signature checks.";
    return { out, why, at, exit: 0, scene: "valid" };
  }

  const esc = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  function pretty(obj) {
    const json = JSON.stringify(obj, null, 2);
    return json.split("\n").map((line) => {
      let h = esc(line)
        .replace(/^(\s*)"([^"]+)":/, '$1<span class="k">"$2"</span><span class="p">:</span>')
        .replace(/: "([^"]*)"/g, ': <span class="s">"$1"</span>')
        .replace(/(\s)"([^"]*)"(,?)$/, '$1<span class="s">"$2"</span>$3')
        .replace(/: (null|\[\])/g, ': <span class="n">$1</span>');
      if (/"(verdict|error)"/.test(line)) h = '<span class="hl">' + h + "</span>";
      return h;
    }).join("\n");
  }

  const COLORS = { VALID: "var(--valid)", INVALID: "var(--invalid)", INDETERMINATE: "var(--indet)" };
  function render() {
    const f = Object.fromEntries([...form.elements].filter((e) => e.type === "checkbox").map((e) => [e.name, e.checked]));
    const r = verify(f);
    const v = $("v");
    v.textContent = r.out.verdict;
    v.style.setProperty("--vc", COLORS[r.out.verdict]);
    $("exit").textContent = "exit " + r.exit;
    $("cmd").textContent = "warded-verify verify --at " + r.at + " bundle.json";
    $("why-text").textContent = r.why;
    const j = $("json");
    j.innerHTML = pretty(r.out);
    if (!reduce) { j.classList.remove("flash"); void j.offsetWidth; j.classList.add("flash"); }
    S.verdict = r.scene;
    S.flags = f;
  }
  form.addEventListener("change", render);
  form.addEventListener("reset", () => setTimeout(render, 0));
  form.addEventListener("submit", (e) => e.preventDefault());
  render();

  // ---------------------------------------------------------- HUD: scene, lens, timecode
  const SCENES = {
    intro: ["00", "Titles"], hero: ["01", "Opening"], rule: ["02", "The rule"], why: ["03", "The question"],
    verdicts: ["04", "Three verdicts"], play: ["05", "Break the bundle"], "how-0": ["06", "Delegate"],
    "how-1": ["06", "Consent"], "how-2": ["06", "Revoke"], "how-3": ["06", "Verify"], built: ["07", "Built twice"],
    roadmap: ["08", "Roadmap"], principles: ["09", "Principles"], gateway: ["10", "The gateway"], end: ["11", "Fin"],
  };
  const sc = document.getElementById("hud-sc"), ti = document.getElementById("hud-title");
  const lens = document.getElementById("hud-lens"), tc = document.getElementById("hud-tc");
  const GLYPHS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/<>";
  let shown = null, scramble = 0, lastMm = 0;
  const t0 = performance.now();
  const pad = (n) => String(Math.floor(n)).padStart(2, "0");
  function hud(now) {
    const [n, name] = SCENES[S.stage] || SCENES.hero;
    if (S.stage !== shown) { shown = S.stage; scramble = 0; sc.textContent = "SC " + n; }
    if (scramble <= name.length + 4) {
      scramble += reduce ? 99 : 0.6;
      const k = Math.floor(scramble);
      ti.textContent = name.split("").map((ch, i) => (i < k - 3 || ch === " " ? ch : GLYPHS[(Math.random() * GLYPHS.length) | 0])).join("");
    }
    if (S.lens && S.lens.mm !== lastMm) { lastMm = S.lens.mm; lens.textContent = lastMm + "mm"; }
    // Film time: the page is a seven-minute reel, plus the seconds you spend in it.
    const max = document.documentElement.scrollHeight - innerHeight || 1;
    const secs = (scrollY / max) * 420 + (now - t0) / 1000 * 0.25;
    tc.textContent = `${pad(secs / 3600)}:${pad((secs / 60) % 60)}:${pad(secs % 60)}:${pad((secs * 24) % 24)}`;
    requestAnimationFrame(hud);
  }
  requestAnimationFrame(hud);

  // ---------------------------------------------------------- copy
  document.querySelectorAll("[data-copy]").forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(document.getElementById(b.dataset.copy).textContent);
        b.textContent = "copied";
      } catch (e) { b.textContent = "select ↖"; }
      setTimeout(() => (b.textContent = "copy"), 1600);
    });
  });
})();
