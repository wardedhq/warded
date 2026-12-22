// Warded website: page behaviour. Works without the 3D scene; the scene
// (ward.js) reads window.WARD_STATE every frame.
(() => {
  "use strict";

  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  // Translations: a page may load a dictionary keyed by the English text (assets/i18n-fr.js).
  const I18N = window.WARD_I18N || {};
  const tr = (s) => I18N[s] || s;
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

  // ---------------------------------------------------------- verdict legend drives the scene
  for (const [cls, v] of [["v-valid", "valid"], ["v-invalid", "invalid"], ["v-indet", "indet"]]) {
    const el = document.querySelector(".lg." + cls);
    if (!el) continue;
    el.addEventListener("pointerenter", () => (S.hover = v));
    el.addEventListener("pointerleave", () => (S.hover = null));
  }

  // ---------------------------------------------------------- tabs (examples, scenarios)
  function tabs(list, onSelect) {
    const btns = [...list.querySelectorAll('[role="tab"]')];
    const select = (btn, focus) => {
      for (const b of btns) {
        const on = b === btn;
        b.setAttribute("aria-selected", on);
        b.tabIndex = on ? 0 : -1;
        const panel = b.getAttribute("aria-controls") && document.getElementById(b.getAttribute("aria-controls"));
        if (panel) panel.hidden = !on;
      }
      if (focus) btn.focus();
      onSelect && onSelect(btn);
    };
    btns.forEach((b, i) => {
      b.addEventListener("click", () => select(b));
      b.addEventListener("keydown", (e) => {
        const d = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
        if (!d) return;
        e.preventDefault();
        select(btns[(i + d + btns.length) % btns.length], true);
      });
    });
  }
  const caseTabs = document.querySelector(".case-tabs");
  if (caseTabs) tabs(caseTabs, (btn) => {
    const p = document.getElementById(btn.getAttribute("aria-controls"));
    if (p && !reduce) { p.classList.remove("flash"); void p.offsetWidth; p.classList.add("flash"); }
  });

  const $ = (id) => document.getElementById(id);

  // ---------------------------------------------------------- use cases by role
  const roleTabs = document.querySelector(".role-tabs");
  if (roleTabs) tabs(roleTabs, (btn) => {
    const p = document.getElementById(btn.getAttribute("aria-controls"));
    if (p && !reduce) { p.classList.remove("flash"); void p.offsetWidth; p.classList.add("flash"); }
  });

  // ---------------------------------------------------------- integrations map
  const NODES = {
    spec: ["now", "Specification warded/0.8", "Six RFCs and thirteen recorded design decisions: identity, delegation and revocation, agreements, negotiation, canonical JSON and signatures, resource requests.", "Available now · CC-BY-4.0"],
    go: ["now", "Go reference verifier", "A library and the warded-verify command, standard library only. Verifies agreements, negotiations, key event logs and agent requests.", "Available now · Apache-2.0"],
    ts: ["now", "TypeScript verifier", "Written from the specification alone, without reading the Go code. Runs on Node.js 24 with no dependencies.", "Available now · Apache-2.0"],
    vectors: ["now", "Shared test vectors", "1671 positive, negative and adversarial cases. CI fails unless both verifiers agree with each other and with the expected result.", "Available now · CC0"],
    mcp: ["prog", "warded-mcp enforcement", "The first resource server: before reading chats or sending a message, it checks the agent's signed request against the owner's grant, on top of its own policy and human confirmation. One command revokes an agent.", "Merged, off by default · completes milestone M5"],
    mcpad: ["plan", "MCP adapter", "The same check, packaged for any MCP server: the request travels in the tool call metadata, the adapter verifies it and hands your server a decision.", "Planned · SDKs and interoperability"],
    http: ["plan", "HTTP adapter", "Middleware that verifies a signed Warded request carried with an HTTP call, so a web API gets the same per-call authority as an MCP tool.", "Planned · SDKs and interoperability"],
    "sdk-go": ["plan", "Go SDK", "Create, sign and assemble delegations, consents, requests and statuses, with the reference verifier underneath.", "Planned · SDKs and interoperability"],
    "sdk-ts": ["plan", "TypeScript SDK", "The same building blocks for Node.js, browsers and agent frameworks, on top of the clean-room verifier.", "Planned · SDKs and interoperability"],
    evidence: ["plan", "Evidence and receipts", "Signed lifecycle events, receipts of executed operations and agreement history, so the past stays provable after a revocation.", "Planned · evidence and lifecycle"],
    m31: ["plan", "Agents in negotiations", "A negotiation-scoped delegation, so an agent can propose, invite and reject for its principal, not only consent.", "Planned · milestone M3.1"],
    cont: ["now", "Agreement continuity", "An agreement keeps its identity when the protocol version changes. Its parties carry it forward with an amendment, signed under the new rules, and the evidence keeps the earlier versions unchanged.", "Available now · milestone M6"],
    m2b1: ["now", "Witness checkpoints", "Optional witnesses that bound how old the key events behind a result may be, so a withheld rotation cannot hide for long.", "Available now · milestones M2b.1 and M6"],
    snap: ["now", "Key snapshots", "A verifier can add the key history it already holds, or a snapshot it made itself, so a long history does not have to travel with every piece of evidence.", "Available now · milestone M6"],
    registry: ["plan", "Optional shared registries", "Revocation and agreement registries with inclusion proofs, for those who want a common place to publish. The protocol keeps working without them.", "Planned, optional · network integration"],
  };
  const STL = { now: "Available", prog: "In progress", plan: "Planned" };
  const nodes = [...document.querySelectorAll(".node")];
  function showNode(btn) {
    const [st, t, d, w] = NODES[btn.dataset.node];
    for (const n of nodes) n.classList.toggle("sel", n === btn);
    const stEl = $("nd-st");
    stEl.className = "st " + st; stEl.textContent = tr(STL[st]);
    $("nd-t").textContent = tr(t); $("nd-d").textContent = tr(d); $("nd-w").textContent = tr(w);
    const box = document.querySelector(".node-detail");
    if (!reduce) { box.classList.remove("flash"); void box.offsetWidth; box.classList.add("flash"); }
  }
  for (const n of nodes) { n.addEventListener("click", () => showNode(n)); n.addEventListener("pointerenter", () => showNode(n)); n.addEventListener("focus", () => showNode(n)); }
  const first = document.querySelector('.node[data-node="mcp"]');
  if (first) showNode(first);

  // ---------------------------------------------------------- the call pipeline plays when seen
  const fc = document.getElementById("flowcard");
  if (fc) {
    if (reduce || !("IntersectionObserver" in window)) fc.classList.add("running", "static");
    else new IntersectionObserver((es) => { for (const e of es) fc.classList.toggle("running", e.isIntersecting); }, { threshold: 0.35 }).observe(fc);
  }

  // ---------------------------------------------------------- playground
  // Two small models of the specifications, one scenario each. They follow
  // the step order of the RFCs; identifiers are shortened.
  const A = "did:key:z6Mk…Alice", B = "did:key:z6Mk…Bob", G = "did:key:z6Mk…Agent", SRV = "did:key:z6Mk…Server";
  const form = document.getElementById("bundle");

  const SCENARIOS = {
    // RFC-0007 §8–9: Alice grants her agent msg.send on the chat with Bob at one server.
    request: {
      title: "Alice's agent sends “See you at 3” to Bob",
      sub: "grant msg.send · chat with Bob · until 2026-12-17 · request lifetime 5 min",
      cmd: (f) => "warded-verify verify-request --at " + (f.expired ? "2026-12-10T09:09:00Z" : "2026-12-10T09:03:00Z") + " request-bundle.json",
      toggles: [
        ["args", "i", "Change the text after the agent signed", "args digest no longer matches"],
        ["other", "i", "Send to Carol instead of Bob", "resource not in the grant"],
        ["revoked", "i", "Alice revokes the agent", "signed status lists the grant as revoked"],
        ["stale", "d", "Revocation status is stale", "older than max_age at --at"],
        ["expired", "d", "Verify the request 6 minutes later", "past expires_at"],
      ],
      verify(f) {
        const base = { verdict: null, error: null, request_id: null, owner: null, agent: null, server: null, action: null, resource: null, args: null, delegation_revocation: null };
        const inv = f.args ? ["E_REQUEST_ARGS", "The message text no longer matches the digest the agent signed. The server would send words the agent never asked for, so it refuses."]
          : f.revoked ? ["E_REVOKED", "Alice revoked the grant. Every request that relies on it is refused, by this server and by any auditor, whatever comes later."]
          : f.other ? ["E_SCOPE", "The grant names one chat: Bob's. A valid signature from the agent is not authority to write to Carol."]
          : null;
        if (inv) return { out: { ...base, verdict: "INVALID", error: inv[0] }, why: inv[1], exit: 1, scene: "invalid" };
        const out = { ...base, request_id: "sha256:7ac2…19f0", owner: A, agent: G, server: SRV, action: "msg.send", resource: "wa:…Bob", args: "verified" };
        const notes = [f.expired && "E_REQUEST_EXPIRED", f.stale && "E_REVOCATION_STALE"].filter(Boolean);
        if (notes.length) {
          out.verdict = "INDETERMINATE"; out.error = notes[0];
          const why = f.expired && f.stale ? "Two gaps, no defect. The first noted reason is reported."
            : f.expired ? "A request lives five minutes at most. Nothing is wrong with it, but it can no longer authorize anything: the agent must ask again."
            : "No revocation status recent enough to rule out that Alice revoked the agent. Not established until fresher evidence arrives.";
          return { out, why, exit: 2, scene: "indet" };
        }
        out.verdict = "VALID"; out.delegation_revocation = "fresh";
        return { out, why: "The agent holds a fresh grant from Alice for this action, this chat and this server, and the text is exactly what it signed. The server still applies its own rules and asks Alice to confirm, and refuses the same request twice.", exit: 0, scene: "valid" };
      },
      flags: (f) => ({ tamper: f.args, scope: f.other, revoked: f.revoked, stale: f.stale || f.expired }),
    },
    // RFC-0004 §8–9: Alice consents through her agent (one link, check "status"), Bob himself.
    agreement: {
      title: "“Shared calendar access”, Alice via her agent and Bob",
      sub: "rule unanimous · not_after 2027-06-30",
      cmd: (f) => "warded-verify verify --at " + (f.late ? "2027-09-01T12:00:00Z" : "2026-12-08T12:00:00Z") + " bundle.json",
      toggles: [
        ["tamper", "i", "Edit the text after signing", "consents name another version"],
        ["scope", "i", "Agent signs outside its delegation", "leaf scope does not cover the consent"],
        ["revoked", "i", "Alice revokes the delegation", "signed status lists the link as revoked"],
        ["stale", "d", "Revocation status is stale", "issued more than max_age before --at"],
        ["nobob", "d", "Bob has not signed yet", "a required consent is missing"],
        ["late", "t", "Verify after not_after", "--at 2027-09-01"],
      ],
      verify(f) {
        const out = { verdict: null, error: null, version_id: null, state: null, missing_consents: null, window: null, delegation_revocation: null };
        const inv = f.tamper ? ["E_WRONG_AGREEMENT", "The text changed, so its content-derived version id changed. Both consents still name the old version: a signature never moves to new text."]
          : f.scope ? ["E_SCOPE", "The agent consented beyond what Alice delegated. Authority can narrow at each hop, never grow."]
          : f.revoked ? ["E_REVOKED", "Alice revoked the delegation her agent relied on. The consent is void, and it stays void whatever later evidence arrives."]
          : null;
        if (inv) return { out: { ...out, verdict: "INVALID", error: inv[0] }, why: inv[1], exit: 1, scene: "invalid" };
        const notes = [];
        const aliceCounted = !f.stale;
        if (!aliceCounted) notes.push("E_REVOCATION_STALE");
        const missing = [!aliceCounted && A, f.nobob && B].filter(Boolean);
        out.version_id = "sha256:4f1c…a07e";
        out.state = missing.length ? "PROPOSED" : "ACCEPTED";
        out.missing_consents = missing;
        if (missing.length) notes.push("E_CONSENT_MISSING");
        out.delegation_revocation = aliceCounted ? "fresh" : "none";
        if (notes.length) {
          out.verdict = "INDETERMINATE"; out.error = notes[0];
          let why = f.stale
            ? "No revocation status recent enough to rule out a revocation, so Alice's consent is not counted. Nothing is wrong yet: fresher evidence may settle it."
            : "Every participant must consent. The agreement stays PROPOSED until Bob signs; nothing is wrong with what is there.";
          if (f.stale && f.nobob) why = "Two gaps, no defect: Alice's delegation has no fresh status and Bob has not signed. The first noted reason is reported.";
          return { out, why, exit: 2, scene: "indet" };
        }
        out.verdict = "VALID";
        out.window = f.late ? "AFTER_VALIDITY" : "WITHIN_VALIDITY";
        const why = f.late
          ? "Still VALID: the agreement was established. The window says it has ended; whether to act on it now is the resource owner's decision."
          : "Every required consent is counted, the agent's authority is in scope and fresh, and every signature checks.";
        return { out, why, exit: 0, scene: "valid" };
      },
      flags: (f) => f,
    },
  };
  let scn = SCENARIOS.request;

  function build() {
    $("b-title").textContent = tr(scn.title);
    $("b-sub").textContent = tr(scn.sub);
    $("toggles").innerHTML = scn.toggles.map(([name, cls, label, hint]) =>
      `<li><label class="tg ${cls}"><input type="checkbox" name="${name}"><span class="sw"></span><span class="tx"><b>${tr(label)}</b><span>${tr(hint)}</span></span></label></li>`).join("");
    render();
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
    const r = scn.verify(f);
    const v = $("v");
    v.textContent = r.out.verdict;
    v.style.setProperty("--vc", COLORS[r.out.verdict]);
    $("exit").textContent = "exit " + r.exit;
    $("cmd").textContent = scn.cmd(f);
    $("why-text").textContent = tr(r.why);
    const j = $("json");
    j.innerHTML = pretty(r.out);
    if (!reduce) { j.classList.remove("flash"); void j.offsetWidth; j.classList.add("flash"); }
    S.verdict = r.scene;
    S.flags = scn.flags(f);
  }
  form.addEventListener("change", render);
  form.addEventListener("reset", () => setTimeout(render, 0));
  form.addEventListener("submit", (e) => e.preventDefault());
  tabs(document.querySelector(".lab-tabs"), (btn) => { scn = SCENARIOS[btn.dataset.scn]; build(); });
  build();

  // ---------------------------------------------------------- chapter rail + active nav link
  const CHAPTERS = { hero: ["00", "Warded"], problem: ["01", "The problem"], uses: ["02", "Use cases"], examples: ["03", "Walkthroughs"],
    how: ["04", "How it works"], try: ["05", "Try it"], proof: ["06", "Proof"], integrations: ["07", "Integrations"], open: ["08", "Open by design"] };
  const chEls = [...document.querySelectorAll("main [data-ch]")];
  const navLinks = [...document.querySelectorAll(".nav-links a[data-ch]")];
  const howIdx = [...document.querySelectorAll(".how-index li")];
  const railN = $("rail-n"), railT = $("rail-t"), railFill = $("rail-fill");
  let curCh = null;
  function chapter() {
    const mid = innerHeight * 0.5;
    let ch = "hero";
    for (const el of chEls) { const r = el.getBoundingClientRect(); if (r.top <= mid && r.bottom >= mid) ch = el.dataset.ch; }
    if (ch !== curCh) {
      curCh = ch;
      const [n, name] = CHAPTERS[ch];
      railN.textContent = n; railT.textContent = tr(name);
      document.documentElement.classList.toggle("in-hero", ch === "hero");
      for (const a of navLinks) a.classList.toggle("on", a.dataset.ch === ch);
    }
    const max = document.documentElement.scrollHeight - innerHeight || 1;
    railFill.style.transform = `scaleY(${Math.min(1, scrollY / max)})`;
    for (const li of howIdx) li.classList.toggle("on", li.dataset.step === S.stage);
  }
  addEventListener("scroll", chapter, { passive: true });
  addEventListener("resize", chapter);
  chapter();

  // ---------------------------------------------------------- copy
  document.querySelectorAll("[data-copy]").forEach((b) => {
    b.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(document.getElementById(b.dataset.copy).textContent);
        b.textContent = tr("copied");
      } catch (e) { b.textContent = tr("select ↖"); }
      setTimeout(() => (b.textContent = tr("copy")), 1600);
    });
  });
})();
