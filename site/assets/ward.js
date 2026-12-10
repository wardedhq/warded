// Warded website: the Ward, a scene modelled in Blender (site/3d/ward.py),
// lit by a studio HDRI rendered in Blender, and shot live with three.js like
// a film: one camera move per section, depth of field, bloom, anamorphic
// streaks, grain and a grade. It follows window.WARD_STATE (page.js).
import * as THREE from "three";
import { GLTFLoader } from "three/addons/loaders/GLTFLoader.js";
import { RGBELoader } from "three/addons/loaders/RGBELoader.js";
import { RoomEnvironment } from "three/addons/environments/RoomEnvironment.js";
import { EffectComposer } from "three/addons/postprocessing/EffectComposer.js";
import { RenderPass } from "three/addons/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/addons/postprocessing/UnrealBloomPass.js";
import { BokehPass } from "three/addons/postprocessing/BokehPass.js";
import { OutputPass } from "three/addons/postprocessing/OutputPass.js";
import { ShaderPass } from "three/addons/postprocessing/ShaderPass.js";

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

// ------------------------------------------------------------------ the shot list
// r: distance, az/el: orbit angles in degrees (az only grows, so scrolling
// down always carries the camera forward around the Ward), fov, sx/sy: where
// the subject sits in the frame (fraction of width/height), e: evidence
// scatter (0 = assembled into the core), fade: canvas opacity, spin: rotation
// speed, v: verdict colour forced by the shot.
const SHOTS = {
  intro: { r: 26, az: -60, el: 28, fov: 22, sx: 0, sy: 0, e: 1.6, fade: 1, spin: 0.3 },
  hero: { r: 6.6, az: 24, el: 12, fov: 30, sx: 0.26, sy: 0, e: 1, fade: 1, spin: 1 },
  rule: { r: 3.1, az: 84, el: -8, fov: 44, sx: 0, sy: 0, e: 1.25, fade: 0.62, spin: 0.35 },
  why: { r: 8.4, az: 140, el: 24, fov: 30, sx: 0.22, sy: -0.05, e: 0.9, fade: 0.8, spin: 0.8 },
  verdicts: { r: 11, az: 182, el: 58, fov: 30, sx: 0, sy: -0.15, e: 0.7, fade: 0.42, spin: 0.8 },
  play: { r: 10, az: 214, el: 8, fov: 30, sx: 0.24, sy: 0.2, e: 0, fade: 0.8, spin: 0.45 },
  "how-0": { r: 6.8, az: 252, el: 16, fov: 30, sx: 0.2, sy: 0, e: 0.85, fade: 0.95, spin: 0.7 },
  "how-1": { r: 6.2, az: 276, el: 6, fov: 32, sx: 0.2, sy: 0, e: 0.45, fade: 0.95, spin: 0.7 },
  "how-4": { r: 6, az: 288, el: 2, fov: 32, sx: 0.2, sy: 0, e: 0.3, fade: 0.95, spin: 0.6 },
  "how-2": { r: 5.6, az: 300, el: -6, fov: 34, sx: 0.2, sy: 0, e: 0.5, fade: 0.95, spin: 0.5, v: "invalid" },
  "how-3": { r: 5.3, az: 332, el: 10, fov: 34, sx: 0.2, sy: 0, e: 0, fade: 0.95, spin: 0.9, v: "valid" },
  built: { r: 15, az: 362, el: 4, fov: 28, sx: 0, sy: 0, e: 0.55, fade: 0.35, spin: 0.6 },
  roadmap: { r: 9.5, az: 392, el: -24, fov: 30, sx: 0.27, sy: 0.14, e: 0.6, fade: 0.6, spin: 0.7 },
  principles: { r: 10, az: 422, el: 30, fov: 30, sx: 0.27, sy: 0.1, e: 0.8, fade: 0.6, spin: 0.7 },
  gateway: { r: 8, az: 452, el: 10, fov: 30, sx: 0, sy: 0, e: 0.4, fade: 0.45, spin: 0.6 },
  end: { r: 6, az: 484, el: 6, fov: 32, sx: 0, sy: -0.24, e: 0.2, fade: 0.95, spin: 1.4 },
};
const KEYS = ["r", "az", "el", "fov", "sx", "sy", "e", "fade", "spin"];

try {
  await start();
} catch (err) {
  console.warn("Ward scene unavailable:", err);
  document.documentElement.classList.add("no-webgl");
  window.WARD_FAILED = true;
  dispatchEvent(new Event("ward-ready"));
}

async function start() {
  const renderer = new THREE.WebGLRenderer({ canvas, antialias: false, powerPreference: "high-performance" });
  renderer.setClearColor(0x04050a, 1);
  renderer.toneMapping = THREE.AgXToneMapping;
  renderer.toneMappingExposure = 1.2;
  renderer.outputColorSpace = THREE.SRGBColorSpace;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(30, 1, 0.1, 120);
  const target = new THREE.Vector3();

  // ---------------------------------------------------------------- light: the Blender studio
  const pmrem = new THREE.PMREMGenerator(renderer);
  const [hdr, gltf] = await Promise.all([
    new RGBELoader().loadAsync(new URL("studio.hdr", import.meta.url).href).catch(() => null),
    new GLTFLoader().loadAsync(new URL("ward.glb", import.meta.url).href),
  ]);
  if (hdr) {
    hdr.mapping = THREE.EquirectangularReflectionMapping;
    scene.environment = pmrem.fromEquirectangular(hdr).texture;
    hdr.dispose();
  } else {
    scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  }
  scene.environmentIntensity = 1.7;
  scene.environmentRotation = new THREE.Euler(0, 0, 0);

  const key = new THREE.DirectionalLight(0xdfe6ff, 1.4);
  key.position.set(5, 6, 4);
  scene.add(key);
  for (const [c, i, p] of [[0xc58bff, 40, [-5, -1.5, 3]], [0x6ff0d2, 26, [2, -4, -4]]]) {
    const l = new THREE.PointLight(c, i, 0, 2);
    l.position.set(...p);
    scene.add(l);
  }

  // ---------------------------------------------------------------- model and materials
  const spin = new THREE.Group();
  spin.add(gltf.scene);
  scene.add(spin);

  // The gem: a custom brilliant shader. Each flat facet refracts the Blender
  // studio HDRI three times (one IOR per colour channel, which gives the fire),
  // bounces it once inside the stone, and adds a Fresnel reflection on top.
  // Transmission alone would refract the black background and read dark.
  const gem = new THREE.ShaderMaterial({
    uniforms: {
      env: { value: hdr || null }, tint: { value: new THREE.Color(0xdfe4ff) },
      glow: { value: new THREE.Color(0x000000) }, gain: { value: 1.25 }, has: { value: hdr ? 1 : 0 },
    },
    vertexShader: `
      varying vec3 vW; varying vec3 vN;
      void main(){ vec4 w = modelMatrix * vec4(position,1.); vW = w.xyz;
        vN = normalize(mat3(modelMatrix) * normal); gl_Position = projectionMatrix * viewMatrix * w; }`,
    fragmentShader: `
      uniform sampler2D env; uniform vec3 tint; uniform vec3 glow; uniform float gain; uniform float has;
      varying vec3 vW; varying vec3 vN;
      vec3 sky(vec3 d){ d = normalize(d);
        vec2 uv = vec2(atan(d.z, d.x) * 0.15915494 + 0.5, asin(clamp(d.y,-1.,1.)) * 0.31830989 + 0.5);
        // The studio HDRI is black between its soft boxes: add a dim cyclorama
        // and a ring of thin strip lights so every facet finds something to catch.
        vec3 fill = mix(vec3(.012,.015,.04), vec3(.09,.085,.2), smoothstep(-.8, .9, d.y));
        float strips = pow(abs(sin(atan(d.z, d.x) * 5.)), 60.) * smoothstep(-.3, .4, d.y) * 2.2;
        float halo = pow(max(d.y, 0.), 6.) * 1.6;
        vec3 lab = fill + vec3(.85,.9,1.) * strips + vec3(.8,.75,1.) * halo;
        return lab + (has > .5 ? texture2D(env, uv).rgb : vec3(0.)); }
      vec3 bounce(vec3 V, vec3 N, float eta){ vec3 t = refract(V, N, eta);
        vec3 M = normalize(vec3(-N.x, N.y * .35 - .8, -N.z));
        return reflect(t, M); }
      void main(){
        vec3 V = normalize(vW - cameraPosition);
        vec3 N = normalize(vN); if (dot(N, V) > 0.) N = -N;
        vec3 fire = vec3(sky(bounce(V,N,1./2.32)).r, sky(bounce(V,N,1./2.42)).g, sky(bounce(V,N,1./2.54)).b);
        float F = .17 + .83 * pow(1. - max(dot(-V, N), 0.), 5.);
        vec3 refl = sky(reflect(V, N));
        vec3 c = (fire * tint * (1. - F) + refl * F) * gain;
        c += c * c * .35 + glow;
        gl_FragColor = vec4(c, 1.);
        #include <tonemapping_fragment>
        #include <colorspace_fragment>
      }`,
  });
  const heartMat = new THREE.MeshBasicMaterial({ color: 0xffffff, toneMapped: false });
  const metal = new THREE.MeshPhysicalMaterial({ color: 0xa3abcc, metalness: 1, roughness: 0.16, clearcoat: 0.6, clearcoatRoughness: 0.08, envMapIntensity: 1.5, emissive: 0x000000 });
  const ringMat = new THREE.MeshPhysicalMaterial({ color: 0xbec5e6, metalness: 1, roughness: 0.08, clearcoat: 0.9, clearcoatRoughness: 0.04, envMapIntensity: 1.6, emissive: 0x000000 });
  const tickMat = new THREE.MeshStandardMaterial({ color: 0x9aa3cc, metalness: 1, roughness: 0.3, envMapIntensity: 1.2, emissive: 0x000000 });
  const nodeMat = new THREE.MeshBasicMaterial({ color: 0xffffff, toneMapped: false });
  const shardMat = new THREE.MeshPhysicalMaterial({
    color: 0xffffff, metalness: 0, roughness: 0.03, transmission: 0.85, thickness: 0.4, ior: 1.7,
    dispersion: 0.8, iridescence: 1, iridescenceIOR: 1.3, envMapIntensity: 3.2, flatShading: true, emissive: 0x161c38,
  });

  let heart, cage;
  const rings = [], nodes = {}, shards = [];
  const nameOf = (o) => (/^(Shard|Node|Ring|Joint|Core|Heart|Cage)/.test(o.name) ? o.name : (o.parent && o.parent.name) || o.name);
  gltf.scene.traverse((o) => {
    if (!o.isMesh) return;
    const n = nameOf(o);
    if (/_Halo/.test(n)) o.material = metal;
    else if (/_Ticks/.test(n)) o.material = tickMat;
    else if (/^Core/.test(n)) { o.geometry = o.geometry.toNonIndexed(); o.geometry.computeVertexNormals(); o.material = gem; }
    else if (/^Heart/.test(n)) { o.material = heartMat; heart = o; }
    else if (/^Cage/.test(n)) { o.material = metal; cage = o; }
    else if (/^Joint_/.test(n)) o.material = metal;
    else if (/^Ring_/.test(n)) { o.material = ringMat; rings.push(o); }
    else if (/^Node_/.test(n)) { o.material = nodeMat; nodes[n.slice(5)] = o; }
    else if (/^Shard_/.test(n)) {
      o.material = shardMat;
      const p0 = o.position.clone();
      shards.push({
        o, p0, dir: p0.clone().normalize(), s0: o.scale.clone(),
        axis: new THREE.Vector3().randomDirection(), w: 0.3 + Math.random() * 0.9,
        ph: Math.random() * Math.PI * 2, lag: Math.random() * 0.35,
      });
    }
  });

  // ---------------------------------------------------------------- beams: the story, acted out
  const BEAM_N = 72;
  const beamMat = () => new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, toneMapped: false,
    uniforms: { time: { value: 0 }, color: { value: new THREE.Color() }, alpha: { value: 0 }, broken: { value: 0 }, px: { value: 1 } },
    vertexShader: /* glsl */ `
      attribute float u;
      uniform float time, px;
      varying float vU; varying float vP;
      void main() {
        vU = u;
        float h = fract(time * 0.42);
        float d1 = u - h, d2 = u - fract(h + 0.5);
        vP = exp(-d1 * d1 * 300.0) + 0.55 * exp(-d2 * d2 * 300.0);
        vec4 mv = modelViewMatrix * vec4(position, 1.0);
        gl_PointSize = px * (4.0 + vP * 10.0) * (8.0 / -mv.z);
        gl_Position = projectionMatrix * mv;
      }`,
    fragmentShader: /* glsl */ `
      uniform vec3 color; uniform float alpha, broken, time;
      varying float vU; varying float vP;
      float hash(float x) { return fract(sin(x) * 43758.5453); }
      void main() {
        float m = smoothstep(0.5, 0.0, length(gl_PointCoord - 0.5));
        float gap = broken * (1.0 - smoothstep(0.05, 0.12, abs(vU - 0.5)));
        float flick = 1.0 - broken * 0.6 * step(0.55, hash(floor(time * 18.0) + vU * 7.0));
        float a = alpha * m * (0.25 + vP * 1.7) * (1.0 - gap) * flick;
        gl_FragColor = vec4(color * (1.0 + vP * 2.8), a);
      }`,
  });
  const beams = {};
  for (const id of ["deleg", "agent", "bob", "charlie"]) {
    const g = new THREE.BufferGeometry();
    g.setAttribute("position", new THREE.BufferAttribute(new Float32Array(BEAM_N * 3), 3));
    const u = new Float32Array(BEAM_N);
    for (let i = 0; i < BEAM_N; i++) u[i] = i / (BEAM_N - 1);
    g.setAttribute("u", new THREE.BufferAttribute(u, 1));
    const pts = new THREE.Points(g, beamMat());
    pts.frustumCulled = false;
    spin.add(pts);
    beams[id] = { pts, a: 0, col: COLORS.neutral.clone(), br: 0 };
  }
  const ends = { deleg: ["Alice", "Agent"], agent: ["Agent", null], bob: ["Bob", null], charlie: ["Charlie", null] };
  const pA = new THREE.Vector3(), pB = new THREE.Vector3(), pC = new THREE.Vector3();
  function placeBeam(id) {
    const [from, to] = ends[id];
    if (!nodes[from]) return;
    nodes[from].getWorldPosition(pA); spin.worldToLocal(pA);
    if (to && nodes[to]) { nodes[to].getWorldPosition(pB); spin.worldToLocal(pB); } else pB.set(0, 0, 0);
    pC.copy(pA).add(pB).multiplyScalar(0.5);
    const len = pC.length() || 1;
    pC.multiplyScalar(1 + (to ? 0.9 : 0.35) / len);
    const p = beams[id].pts.geometry.attributes.position;
    for (let i = 0; i < BEAM_N; i++) {
      const t = i / (BEAM_N - 1), it = 1 - t;
      p.setXYZ(i,
        it * it * pA.x + 2 * it * t * pC.x + t * t * pB.x,
        it * it * pA.y + 2 * it * t * pC.y + t * t * pB.y,
        it * it * pA.z + 2 * it * t * pC.z + t * t * pB.z);
    }
    p.needsUpdate = true;
  }

  // ---------------------------------------------------------------- shockwave: a verdict lands
  const shock = new THREE.Mesh(
    new THREE.SphereGeometry(1, 64, 32),
    new THREE.ShaderMaterial({
      transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, toneMapped: false,
      uniforms: { color: { value: new THREE.Color() }, alpha: { value: 0 } },
      vertexShader: `varying vec3 vN; varying vec3 vV;
        void main(){ vec4 mv = modelViewMatrix*vec4(position,1.); vN = normalize(normalMatrix*normal); vV = normalize(-mv.xyz); gl_Position = projectionMatrix*mv; }`,
      fragmentShader: `uniform vec3 color; uniform float alpha; varying vec3 vN; varying vec3 vV;
        void main(){ float f = pow(1.0 - abs(dot(vN, vV)), 3.0); gl_FragColor = vec4(color*2.2, f*alpha); }`,
    }),
  );
  shock.visible = false;
  spin.add(shock);
  let shockT = 9;
  const fireShock = () => { if (!reduce) shockT = 0; };

  // ---------------------------------------------------------------- dust: depth, and bokeh near the lens
  const N = mobile() ? 500 : 1400;
  const dp = new Float32Array(N * 3), ds = new Float32Array(N);
  for (let i = 0; i < N; i++) {
    const v = new THREE.Vector3().randomDirection().multiplyScalar(3 + Math.random() * 18);
    dp.set([v.x, v.y, v.z], i * 3);
    ds[i] = Math.random();
  }
  const dustGeo = new THREE.BufferGeometry();
  dustGeo.setAttribute("position", new THREE.BufferAttribute(dp, 3));
  dustGeo.setAttribute("seed", new THREE.BufferAttribute(ds, 1));
  const dustMat = new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
    uniforms: { time: { value: 0 }, px: { value: 1 } },
    vertexShader: `attribute float seed; uniform float time, px; varying float vA; varying float vNear;
      void main(){ vec3 p = position; p.y += sin(time*0.2 + seed*40.)*0.15; vec4 mv = modelViewMatrix*vec4(p,1.);
        float dist = -mv.z; vNear = smoothstep(4.0, 1.2, dist);
        gl_PointSize = px * (1.2 + seed*2.2) * (14.0/dist) * (1.0 + vNear*10.0);
        vA = (0.25 + 0.75*seed) * smoothstep(0.3, 1.5, dist); gl_Position = projectionMatrix*mv; }`,
    fragmentShader: `varying float vA; varying float vNear;
      void main(){ float r = length(gl_PointCoord-.5); float disc = smoothstep(.5, .42, r) * (.35 + .65*smoothstep(.2,.5,r));
        float m = mix(smoothstep(.5, 0., r), disc*.5, vNear); gl_FragColor = vec4(vec3(.62,.69,1.)*m*vA*.32, 1.); }`,
  });
  const dust = new THREE.Points(dustGeo, dustMat);
  scene.add(dust);

  // ---------------------------------------------------------------- post: the film pipeline
  const rt = new THREE.WebGLRenderTarget(1, 1, { type: THREE.HalfFloatType, samples: 4 });
  const composer = new EffectComposer(renderer, rt);
  composer.addPass(new RenderPass(scene, camera));
  const bokeh = new BokehPass(scene, camera, { focus: 8, aperture: 0.0012, maxblur: 0.006 });
  composer.addPass(bokeh);
  const bloom = new UnrealBloomPass(new THREE.Vector2(1, 1), 0.55, 0.5, 0.92);
  composer.addPass(bloom);
  composer.addPass(new OutputPass());
  const film = new ShaderPass({
    uniforms: {
      tDiffuse: { value: null }, time: { value: 0 }, res: { value: new THREE.Vector2(1, 1) },
      grain: { value: 0.04 }, ca: { value: 0.0055 }, vignette: { value: 0.55 }, streak: { value: 0.55 }, tint: { value: new THREE.Color(0x8ea2ff) },
    },
    vertexShader: `varying vec2 vUv; void main(){ vUv = uv; gl_Position = projectionMatrix*modelViewMatrix*vec4(position,1.); }`,
    fragmentShader: /* glsl */ `
      uniform sampler2D tDiffuse; uniform float time, grain, ca, vignette, streak; uniform vec2 res; uniform vec3 tint;
      varying vec2 vUv;
      float hash(vec2 p) { return fract(sin(dot(p, vec2(12.9898, 78.233))) * 43758.5453); }
      void main() {
        vec2 c = vUv - 0.5; float d = length(c * vec2(res.x / res.y, 1.0));
        vec2 off = c * ca * (0.4 + d);
        vec3 col = vec3(texture2D(tDiffuse, vUv + off).r, texture2D(tDiffuse, vUv).g, texture2D(tDiffuse, vUv - off).b);
        // anamorphic streak: highlights smear horizontally, tinted by the verdict
        vec3 s = vec3(0.0);
        for (int i = 1; i <= 12; i++) {
          float o = float(i) * 11.0 / res.x;
          vec3 a = texture2D(tDiffuse, vUv + vec2(o, 0.0)).rgb, b = texture2D(tDiffuse, vUv - vec2(o, 0.0)).rgb;
          s += (max(a - 0.8, 0.0) + max(b - 0.8, 0.0)) * (1.0 - float(i) / 13.0);
        }
        col += dot(s, vec3(0.3, 0.5, 0.2)) * mix(tint, vec3(0.7, 0.8, 1.0), 0.4) * streak * 0.3;
        // grade: cool lifted shadows, gentle S-curve
        col = mix(col, col * col * (3.0 - 2.0 * col), 0.16);
        col += vec3(0.002, 0.003, 0.008) * (1.0 - col);
        col *= mix(1.0, smoothstep(1.05, 0.25, d), vignette);
        col += (hash(vUv * res + fract(time * 7.13) * 91.7) - 0.5) * grain;
        gl_FragColor = vec4(col, 1.0);
      }`,
  });
  composer.addPass(film);

  // ---------------------------------------------------------------- sizing and adaptive quality
  let dprCap = mobile() ? 1.5 : 2;
  let tier = mobile() ? 1 : 2; // 2: everything, 1: no depth of field, 0: lower resolution
  bokeh.enabled = tier >= 2;
  let W = 1, H = 1;
  function resize() {
    W = innerWidth; H = innerHeight;
    const dpr = Math.min(devicePixelRatio || 1, dprCap);
    renderer.setPixelRatio(dpr);
    renderer.setSize(W, H, false);
    composer.setPixelRatio(dpr);
    composer.setSize(W, H);
    bloom.resolution.set(W * dpr * 0.5, H * dpr * 0.5);
    film.uniforms.res.value.set(W * dpr, H * dpr);
    for (const b of Object.values(beams)) b.pts.material.uniforms.px.value = dpr;
    dustMat.uniforms.px.value = dpr;
    camera.aspect = W / H;
    camera.updateProjectionMatrix();
  }
  addEventListener("resize", resize);
  resize();

  let acc = 0, frames = 0;
  function adapt(dt) {
    acc += dt; frames++;
    if (frames < 90) return;
    const avg = acc / frames; acc = 0; frames = 0;
    if (avg > 0.026 && tier > 0) {
      tier--;
      if (tier === 1) bokeh.enabled = false;
      if (tier === 0) { dprCap = 1; resize(); }
    }
  }

  // ---------------------------------------------------------------- input
  const pointer = new THREE.Vector2(), pointerT = new THREE.Vector2();
  addEventListener("pointermove", (e) => pointerT.set((e.clientX / innerWidth) * 2 - 1, (e.clientY / innerHeight) * 2 - 1), { passive: true });

  // ---------------------------------------------------------------- direction
  function shotFor(stage) {
    const st = { ...(SHOTS[stage] || SHOTS.hero) };
    if (stage === "play" && innerWidth < 1280) { st.sx = 0; st.fade = 0.45; }
    if (mobile()) {
      st.sx = 0;
      st.sy = stage === "hero" ? 0.3 : st.sy * 0.4;
      st.r *= 1.3;
      if (stage !== "hero" && stage !== "end" && stage !== "intro") st.fade *= 0.55;
    }
    return st;
  }

  // Which streams of light are on, in which colour, and whether they are broken.
  function beamTargets(stage, verdict) {
    const f = S.flags || {};
    const vc = COLORS[verdict] || COLORS.neutral;
    const N0 = COLORS.neutral;
    const T = { deleg: [0.2, N0, 0], agent: [0.2, N0, 0], bob: [0.2, N0, 0], charlie: [0.12, N0, 0] };
    if (stage === "intro" || stage === "rule" || stage === "built") for (const k in T) T[k][0] = 0.05;
    if (stage === "how-0") Object.assign(T, { deleg: [1, N0, 0], agent: [0.04, N0, 0], bob: [0.04, N0, 0] });
    if (stage === "how-1") Object.assign(T, { deleg: [0.55, N0, 0], agent: [1, N0, 0], bob: [1, N0, 0] });
    if (stage === "how-4") Object.assign(T, { deleg: [0.6, N0, 0], agent: [1, COLORS.valid, 0], bob: [0.9, N0, 0] });
    if (stage === "how-2") Object.assign(T, { deleg: [1, COLORS.invalid, 1], agent: [0.4, COLORS.invalid, 0], bob: [0.5, N0, 0] });
    if (stage === "how-3" || stage === "end") {
      const g = COLORS.valid;
      Object.assign(T, { deleg: [0.8, g, 0], agent: [0.9, g, 0], bob: [0.9, g, 0], charlie: [stage === "end" ? 0.75 : 0.1, g, 0] });
    }
    if (stage === "play") {
      T.deleg = f.revoked ? [1, COLORS.invalid, 1] : f.stale ? [0.5, COLORS.indet, 1] : [0.8, vc, 0];
      T.agent = f.tamper || f.scope ? [1, COLORS.invalid, 1] : f.stale ? [0.25, COLORS.indet, 0] : [0.9, vc, 0];
      T.bob = f.tamper ? [1, COLORS.invalid, 1] : f.nobob ? [0, vc, 0] : [0.9, vc, 0];
      T.charlie = [0, vc, 0];
    }
    if (S.hover) {
      const h = COLORS[S.hover];
      for (const k in T) T[k] = [k === "charlie" ? 0.2 : 0.85, h, S.hover === "invalid" && k === "deleg" ? 1 : 0];
    }
    return T;
  }

  // ---------------------------------------------------------------- frame
  const cur = { ...(S.stage === "intro" ? SHOTS.intro : shotFor(S.stage)) };
  cur.fade = 0;
  const color = COLORS.neutral.clone();
  const white = new THREE.Color(1, 1, 1);
  let shake = 0, lastVerdict, lastStage = null, spinV = 0, t = 0;
  const clock = new THREE.Clock();

  function frame() {
    const dt = Math.min(clock.getDelta(), 0.05);
    t += dt;
    adapt(dt);
    const stage = S.stage;
    const st = shotFor(stage);
    // The intro is a single long dolly; everything else is a quicker move.
    const k = reduce ? 1 : 1 - Math.pow(stage === "hero" && cur.r > 12 ? 0.18 : 0.006, dt);

    const verdict = S.hover || st.v || (stage === "play" ? S.verdict : null);
    if (verdict !== lastVerdict) {
      if (verdict === "invalid") shake = 1;
      if (verdict && lastVerdict !== undefined) fireShock();
      lastVerdict = verdict;
    }
    if (stage !== lastStage) {
      if (stage === "how-3") fireShock();
      lastStage = stage;
    }
    if (verdict === "indet") st.e = Math.max(st.e, 0.5);
    if (verdict === "invalid") st.e = Math.max(st.e, 0.25);

    for (const key of KEYS) cur[key] += (st[key] - cur[key]) * (key === "fade" || key === "e" ? Math.min(1, k * 1.6) : k);
    color.lerp(COLORS[verdict] || COLORS.neutral, reduce ? 1 : 1 - Math.pow(0.02, dt));

    // Camera: orbit, handheld breathing, pointer parallax.
    pointer.lerp(pointerT, 1 - Math.pow(0.05, dt));
    const az = THREE.MathUtils.degToRad(cur.az + (reduce ? 0 : pointer.x * 4));
    const el = THREE.MathUtils.degToRad(cur.el + (reduce ? 0 : -pointer.y * 3));
    const hh = reduce ? 0 : 0.018 * cur.r;
    camera.position.set(
      Math.sin(az) * Math.cos(el) * cur.r + Math.sin(t * 0.7) * hh,
      Math.sin(el) * cur.r + Math.sin(t * 0.53 + 1.3) * hh,
      Math.cos(az) * Math.cos(el) * cur.r + Math.cos(t * 0.61) * hh,
    );
    camera.lookAt(target);
    camera.fov = cur.fov;
    camera.setViewOffset(W, H, -cur.sx * W, cur.sy * H, W, H);
    camera.updateProjectionMatrix();
    canvas.style.opacity = String(cur.fade);

    // Depth of field: focus on the gem, wider aperture on close shots.
    bokeh.uniforms.focus.value = cur.r;
    bokeh.uniforms.aperture.value = 0.0005 + 0.003 * (1 - THREE.MathUtils.smoothstep(cur.r, 3, 9));

    // Motion.
    spinV += (S.scrollV * 0.0008 - spinV) * 0.08;
    S.scrollV *= 0.85;
    if (!reduce) {
      spin.rotation.y += dt * 0.1 * cur.spin + spinV * 0.3;
      rings.forEach((r, i) => r.rotateY(dt * (0.16 + i * 0.06) * (i % 2 ? -1 : 1) * cur.spin));
      if (cage) cage.rotation.y -= dt * 0.04;
      for (const n of Object.values(nodes)) n.rotation.y += dt * 1.1;
    }
    shake *= Math.pow(0.03, dt);
    const j = shake * 0.05;
    gltf.scene.position.set((Math.random() - 0.5) * j, (Math.random() - 0.5) * j, 0);

    // Evidence: scattered (e = 1) or absorbed into the core (e = 0).
    for (const sh of shards) {
      const e = THREE.MathUtils.clamp(cur.e * (1 + sh.lag) - sh.lag * 0.5, 0, 1.7);
      sh.o.position.copy(sh.dir).multiplyScalar(0.2 + (sh.p0.length() - 0.2) * e);
      if (!reduce) { sh.o.position.y += Math.sin(t * sh.w + sh.ph) * 0.06 * e; sh.o.rotateOnAxis(sh.axis, dt * sh.w); }
      sh.o.scale.copy(sh.s0).multiplyScalar(THREE.MathUtils.smoothstep(e, 0.04, 0.3));
    }

    // The verdict colours the whole object.
    const pulse = reduce ? 1 : 1 + Math.sin(t * 2.2) * 0.12;
    heartMat.color.copy(color).multiplyScalar(1.8 * pulse);
    if (heart) heart.scale.setScalar(1 + (1 - Math.min(cur.e, 1)) * 0.4);
    nodeMat.color.copy(color).lerp(white, 0.25).multiplyScalar(2);
    ringMat.emissive.copy(color).multiplyScalar(0.2);
    tickMat.emissive.copy(color).multiplyScalar(0.5);
    metal.emissive.copy(color).multiplyScalar(0.1 + shake * 0.8);
    gem.uniforms.tint.value.copy(color).lerp(white, 0.6);
    gem.uniforms.glow.value.copy(color).multiplyScalar(0.04);
    film.uniforms.tint.value.copy(color);

    // Beams.
    const T = beamTargets(stage, verdict);
    for (const id in beams) {
      const b = beams[id], [a, c, br] = T[id];
      b.a += (a - b.a) * Math.min(1, dt * 3);
      b.col.lerp(c, Math.min(1, dt * 4));
      b.br += (br - b.br) * Math.min(1, dt * 5);
      const u = b.pts.material.uniforms;
      u.time.value = t + id.length * 0.37;
      u.alpha.value = b.a;
      u.color.value.copy(b.col);
      u.broken.value = b.br;
      b.pts.visible = b.a > 0.01;
      if (b.pts.visible) placeBeam(id);
    }

    // Shockwave.
    shockT += dt;
    shock.visible = shockT < 1.6;
    if (shock.visible) {
      const p = shockT / 1.6;
      shock.scale.setScalar(0.4 + p * 3.4);
      shock.material.uniforms.alpha.value = (1 - p) * (1 - p) * 1.2;
      shock.material.uniforms.color.value.copy(color);
    }

    dustMat.uniforms.time.value = t;
    film.uniforms.time.value = t;

    // Lens readout for the HUD: 35 mm equivalent focal length from the vertical fov.
    S.lens = { mm: Math.round(12 / Math.tan(THREE.MathUtils.degToRad(cur.fov) / 2)), r: cur.r };

    composer.render();
  }

  // ---------------------------------------------------------------- loop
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
  dispatchEvent(new Event("ward-ready"));
  setTimeout(() => (canvas.style.transition = "none"), 1700);
  loop();
}
