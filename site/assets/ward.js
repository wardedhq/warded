// Warded website: the Ward, a scene modelled in Blender (site/3d/ward.py)
// and rendered live with three.js. It follows window.WARD_STATE (page.js).
import * as THREE from "three";
import { GLTFLoader } from "three/addons/loaders/GLTFLoader.js";
import { RoomEnvironment } from "three/addons/environments/RoomEnvironment.js";
import { EffectComposer } from "three/addons/postprocessing/EffectComposer.js";
import { RenderPass } from "three/addons/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/addons/postprocessing/UnrealBloomPass.js";
import { OutputPass } from "three/addons/postprocessing/OutputPass.js";

const S = window.WARD_STATE;
const canvas = document.getElementById("stage");
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
const mobile = () => innerWidth < 900;

const COLORS = {
  neutral: new THREE.Color(0x8ea2ff),
  valid: new THREE.Color(0x5be38f),
  invalid: new THREE.Color(0xff5d6c),
  indet: new THREE.Color(0xffbf47),
};

// x, y: position as a fraction of the half-viewport; s: scale; e: how far the
// evidence shards are scattered (0 = assembled into the core); fade: canvas
// opacity; spin: rotation speed; v: verdict colour forced by the stage.
const STAGES = {
  hero: { x: 0.44, y: 0.0, s: 1.0, e: 1.0, fade: 1, spin: 1 },
  rule: { x: 0.0, y: 0.0, s: 0.8, e: 1.3, fade: 0.5, spin: 0.6 },
  why: { x: 0.46, y: 0.12, s: 0.78, e: 0.9, fade: 0.75, spin: 0.8 },
  verdicts: { x: 0.0, y: 0.3, s: 0.6, e: 0.7, fade: 0.55, spin: 0.8 },
  play: { x: -0.58, y: -0.04, s: 0.9, e: 0.0, fade: 1, spin: 0.45 },
  "how-0": { x: 0.42, y: 0.0, s: 0.82, e: 0.85, fade: 0.95, spin: 0.7 },
  "how-1": { x: 0.42, y: 0.0, s: 0.82, e: 0.45, fade: 0.95, spin: 0.7 },
  "how-2": { x: 0.42, y: 0.0, s: 0.82, e: 0.5, fade: 0.95, spin: 0.5, v: "invalid" },
  "how-3": { x: 0.42, y: 0.0, s: 0.82, e: 0.0, fade: 0.95, spin: 0.9, v: "valid" },
  built: { x: 0.0, y: 0.0, s: 0.62, e: 0.55, fade: 0.32, spin: 0.6 },
  roadmap: { x: 0.55, y: -0.3, s: 0.55, e: 0.6, fade: 0.6, spin: 0.7 },
  principles: { x: 0.58, y: -0.25, s: 0.55, e: 0.8, fade: 0.6, spin: 0.7 },
  gateway: { x: 0.0, y: 0.0, s: 0.85, e: 0.4, fade: 0.45, spin: 0.6 },
  end: { x: 0.0, y: 0.62, s: 0.8, e: 0.2, fade: 0.9, spin: 1.4 },
};

function fail(err) {
  console.warn("Ward scene unavailable:", err);
  document.documentElement.classList.add("no-webgl");
}

try {
  await start();
} catch (err) {
  fail(err);
}

async function start() {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, powerPreference: "high-performance" });
  renderer.setClearColor(0x05060b, 1);
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.0;
  renderer.outputColorSpace = THREE.SRGBColorSpace;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(32, 1, 0.1, 100);
  camera.position.set(0, 0, 9);

  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.6;

  for (const [c, i, p] of [
    [0x8ea2ff, 60, [4, 3, 4]],
    [0xc58bff, 50, [-4.5, -1.5, 3]],
    [0x6ff0d2, 35, [0, -4, -3]],
  ]) {
    const l = new THREE.PointLight(c, i, 0, 2);
    l.position.set(...p);
    scene.add(l);
  }

  // ---------------------------------------------------------- model
  const gltf = await new GLTFLoader().loadAsync("assets/ward.glb");
  const pivot = new THREE.Group(); // position + scale (stages)
  const spin = new THREE.Group(); // rotation (time, pointer, scroll)
  pivot.add(spin);
  spin.add(gltf.scene);
  scene.add(pivot);

  const glass = new THREE.MeshPhysicalMaterial({
    color: 0xffffff, metalness: 0, roughness: 0.06, transmission: 1, thickness: 1.4, ior: 1.55,
    iridescence: 1, iridescenceIOR: 1.35, iridescenceThicknessRange: [120, 720],
    attenuationColor: new THREE.Color(0x9fb0ff), attenuationDistance: 1.1,
    envMapIntensity: 1.6, flatShading: true,
  });
  const heartMat = new THREE.MeshBasicMaterial({ color: 0xffffff, toneMapped: false });
  const cageMat = new THREE.MeshStandardMaterial({ color: 0x8890b8, metalness: 1, roughness: 0.3, envMapIntensity: 0.9, emissive: 0x000000 });
  const ringMat = new THREE.MeshStandardMaterial({ color: 0x9aa2c4, metalness: 1, roughness: 0.18, envMapIntensity: 1.25, emissive: 0x000000 });
  const tickMat = new THREE.MeshBasicMaterial({ color: 0x8e96c8, transparent: true, opacity: 0.55 });
  const nodeMat = new THREE.MeshBasicMaterial({ color: 0xffffff, toneMapped: false });
  const shardMat = new THREE.MeshPhysicalMaterial({
    color: 0xffffff, metalness: 0, roughness: 0.1, transmission: 0.7, thickness: 0.35, ior: 1.45,
    iridescence: 1, iridescenceIOR: 1.3, envMapIntensity: 3, flatShading: true,
    emissive: 0x2a3466,
  });

  let heart, cage;
  const rings = [], nodes = [], shards = [];
  gltf.scene.traverse((o) => {
    if (!o.isMesh) return;
    const n = o.name;
    // glTF splits multi-material objects into primitives; the node name is on the parent then.
    const name = n.startsWith("Shard_") || n.startsWith("Node_") || n.startsWith("Ring_") ? n : (o.parent && o.parent.name) || n;
    if (/^Core/.test(name)) o.material = glass;
    else if (/^Heart/.test(name)) { o.material = heartMat; heart = o; }
    else if (/^Cage/.test(name)) { o.material = cageMat; cage = o; }
    else if (/_Ticks/.test(name)) o.material = tickMat;
    else if (/^Ring_/.test(name)) { o.material = ringMat; rings.push(o); }
    else if (/^Node_/.test(name)) { o.material = nodeMat; nodes.push(o); }
    else if (/^Shard_/.test(name)) {
      o.material = shardMat;
      const p0 = o.position.clone();
      shards.push({
        o, p0, dir: p0.clone().normalize(), s0: o.scale.clone(),
        axis: new THREE.Vector3(Math.random() - 0.5, Math.random() - 0.5, Math.random() - 0.5).normalize(),
        w: 0.3 + Math.random() * 0.9, ph: Math.random() * Math.PI * 2, lag: Math.random() * 0.35,
      });
    }
  });

  // Verdict light and halo, inside the core.
  const coreLight = new THREE.PointLight(0x8ea2ff, 18, 0, 2);
  spin.add(coreLight);
  const haloTex = (() => {
    const c = document.createElement("canvas");
    c.width = c.height = 128;
    const g = c.getContext("2d");
    const grd = g.createRadialGradient(64, 64, 0, 64, 64, 64);
    grd.addColorStop(0, "rgba(255,255,255,1)");
    grd.addColorStop(0.25, "rgba(255,255,255,.35)");
    grd.addColorStop(1, "rgba(255,255,255,0)");
    g.fillStyle = grd;
    g.fillRect(0, 0, 128, 128);
    return new THREE.CanvasTexture(c);
  })();
  const halo = new THREE.Sprite(new THREE.SpriteMaterial({ map: haloTex, color: 0x8ea2ff, transparent: true, opacity: 0.55, blending: THREE.AdditiveBlending, depthWrite: false }));
  halo.scale.setScalar(2.6);
  spin.add(halo);

  // Signature threads from each actor to the heart.
  const threadGeo = new THREE.BufferGeometry();
  threadGeo.setAttribute("position", new THREE.BufferAttribute(new Float32Array(nodes.length * 6), 3));
  const threadMat = new THREE.LineBasicMaterial({ color: 0x8ea2ff, transparent: true, opacity: 0.35, blending: THREE.AdditiveBlending, depthWrite: false });
  const threads = new THREE.LineSegments(threadGeo, threadMat);
  spin.add(threads);

  // Dust for depth.
  const N = mobile() ? 500 : 1100;
  const dp = new Float32Array(N * 3);
  for (let i = 0; i < N; i++) {
    const v = new THREE.Vector3().randomDirection().multiplyScalar(5 + Math.random() * 12);
    dp.set([v.x, v.y, v.z - 4], i * 3);
  }
  const dustGeo = new THREE.BufferGeometry();
  dustGeo.setAttribute("position", new THREE.BufferAttribute(dp, 3));
  const dust = new THREE.Points(dustGeo, new THREE.PointsMaterial({ color: 0x9fb0ff, size: 0.028, transparent: true, opacity: 0.55, depthWrite: false }));
  scene.add(dust);

  // ---------------------------------------------------------- post
  const composer = new EffectComposer(renderer);
  composer.addPass(new RenderPass(scene, camera));
  const bloom = new UnrealBloomPass(new THREE.Vector2(1, 1), 0.7, 0.5, 0.8);
  composer.addPass(bloom);
  composer.addPass(new OutputPass());

  let halfW = 1, halfH = 1;
  function resize() {
    const w = innerWidth, h = innerHeight;
    const dpr = Math.min(devicePixelRatio || 1, mobile() ? 1.5 : 2);
    renderer.setPixelRatio(dpr);
    renderer.setSize(w, h, false);
    composer.setPixelRatio(dpr);
    composer.setSize(w, h);
    bloom.resolution.set(w * dpr * 0.5, h * dpr * 0.5);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    halfH = Math.tan(THREE.MathUtils.degToRad(camera.fov / 2)) * camera.position.z;
    halfW = halfH * camera.aspect;
  }
  addEventListener("resize", resize);
  resize();

  // ---------------------------------------------------------- input
  const pointer = new THREE.Vector2(), pointerT = new THREE.Vector2();
  addEventListener("pointermove", (e) => {
    pointerT.set((e.clientX / innerWidth) * 2 - 1, (e.clientY / innerHeight) * 2 - 1);
  }, { passive: true });

  // ---------------------------------------------------------- state
  const cur = { x: 0.44, y: 0, s: 1, e: 1.4, fade: 0, spin: 1 };
  const color = COLORS.neutral.clone();
  const tmp = new THREE.Vector3(), tmp2 = new THREE.Vector3();
  let shake = 0, lastVerdict = null, spinV = 0;
  const clock = new THREE.Clock();
  let t = 0;

  function frame() {
    const dt = Math.min(clock.getDelta(), 0.05);
    t += dt;
    const k = reduce ? 1 : 1 - Math.pow(0.0015, dt); // frame-rate independent easing

    const st = { ...(STAGES[S.stage] || STAGES.hero) };
    if (S.stage === "play" && innerWidth < 1280) { st.x = 0; st.fade = 0.45; }
    if (mobile()) {
      st.x = 0;
      st.y = S.stage === "hero" ? 0.72 : st.y * 0.3;
      st.s *= 0.78;
      if (S.stage !== "hero" && S.stage !== "end") st.fade *= 0.55;
    }

    // Verdict: hover on a verdict card > stage-forced > playground (only while it is on screen).
    const verdict = S.hover || st.v || (S.stage === "play" ? S.verdict : null);
    if (verdict !== lastVerdict) {
      if (verdict === "invalid") shake = 1;
      lastVerdict = verdict;
    }
    if (verdict === "indet") st.e = Math.max(st.e, 0.5);
    if (verdict === "invalid") st.e = Math.max(st.e, 0.25);

    for (const key of ["x", "y", "s", "e", "fade", "spin"]) cur[key] += (st[key] - cur[key]) * k;
    color.lerp(COLORS[verdict] || COLORS.neutral, reduce ? 1 : 1 - Math.pow(0.02, dt));

    // Layout.
    const fit = Math.min((halfH * 0.8) / 1.85, (halfW * 0.62) / 1.85);
    pivot.position.set(cur.x * halfW, -cur.y * halfH, 0);
    pivot.scale.setScalar(cur.s * fit);
    canvas.style.opacity = String(cur.fade);

    // Motion.
    spinV += (S.scrollV * 0.0009 - spinV) * 0.08;
    S.scrollV *= 0.85;
    if (!reduce) {
      spin.rotation.y += dt * 0.12 * cur.spin + spinV * 0.4;
      pointer.lerp(pointerT, 1 - Math.pow(0.03, dt));
      spin.rotation.x = 0.18 + pointer.y * 0.18 + Math.sin(t * 0.3) * 0.04;
      spin.rotation.z = -pointer.x * 0.1;
      rings.forEach((r, i) => r.rotateY(dt * (0.18 + i * 0.07) * (i % 2 ? -1 : 1) * cur.spin));
      if (cage) cage.rotation.y -= dt * 0.05;
    } else {
      spin.rotation.set(0.2, 0.6, 0);
    }
    shake *= Math.pow(0.04, dt);
    const j = shake * 0.06;
    gltf.scene.position.set((Math.random() - 0.5) * j, (Math.random() - 0.5) * j, 0);

    // Evidence shards: scattered (e = 1) or absorbed into the core (e = 0).
    for (const sh of shards) {
      const e = THREE.MathUtils.clamp(cur.e * (1 + sh.lag) - sh.lag * 0.5, 0, 1.6);
      const r = 0.2 + (sh.p0.length() - 0.2) * e;
      sh.o.position.copy(sh.dir).multiplyScalar(r);
      if (!reduce) sh.o.position.y += Math.sin(t * sh.w + sh.ph) * 0.06 * e;
      sh.o.scale.copy(sh.s0).multiplyScalar(THREE.MathUtils.smoothstep(e, 0.04, 0.3));
      if (!reduce) sh.o.rotateOnAxis(sh.axis, dt * sh.w);
    }

    // Colour.
    const pulse = reduce ? 1 : 1 + Math.sin(t * 2.2) * 0.12;
    heartMat.color.copy(color).multiplyScalar(1.5 * pulse);
    coreLight.color.copy(color);
    coreLight.intensity = 14 + 10 * pulse + shake * 30;
    halo.material.color.copy(color);
    halo.material.opacity = 0.35 + (1 - Math.min(cur.e, 1)) * 0.3;
    if (heart) heart.scale.setScalar(1 + (1 - Math.min(cur.e, 1)) * 0.25);
    nodeMat.color.copy(color).lerp(new THREE.Color(1, 1, 1), 0.2).multiplyScalar(1.8);
    ringMat.emissive.copy(color).multiplyScalar(0.6);
    tickMat.color.copy(color);
    cageMat.emissive.copy(color).multiplyScalar(0.75 + shake * 0.8);
    threadMat.color.copy(color);
    glass.attenuationColor.copy(color).lerp(new THREE.Color(1, 1, 1), 0.15);

    // Threads follow the actors.
    const pos = threadGeo.attributes.position;
    nodes.forEach((n, i) => {
      n.getWorldPosition(tmp);
      spin.worldToLocal(tmp);
      tmp2.set(0, 0, 0);
      pos.setXYZ(i * 2, tmp2.x, tmp2.y, tmp2.z);
      pos.setXYZ(i * 2 + 1, tmp.x, tmp.y, tmp.z);
      if (!reduce) n.rotation.y += dt * 1.2;
    });
    pos.needsUpdate = true;
    threadMat.opacity = 0.12 + (1 - Math.min(cur.e, 1)) * 0.35;

    dust.rotation.y += dt * 0.006;
    dust.rotation.x = pointer.y * 0.05;

    composer.render();
  }

  // ---------------------------------------------------------- loop
  let running = true;
  function loop() {
    if (!running) return;
    frame();
    requestAnimationFrame(loop);
  }
  document.addEventListener("visibilitychange", () => {
    running = !document.hidden;
    if (running) { clock.getDelta(); loop(); }
  });

  frame();
  canvas.classList.add("ready");
  window.WARD_READY = true;
  setTimeout(() => (canvas.style.transition = "none"), 1700);
  loop();
}
