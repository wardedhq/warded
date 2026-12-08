# Warded website: the "Ward" scene.
#
# Run headless with Blender 4.2+:
#   blender --background --factory-startup --python site/3d/ward.py -- <outdir> [--hdri] [--render]
#
# Always writes <outdir>/ward.glb (loaded by the site with three.js).
#   --hdri    also renders <outdir>/studio.hdr: an equirectangular studio built
#             here from soft boxes, used as the environment by both the Cycles
#             stills and the live WebGL scene, so they share the same light
#   --render  also renders Cycles stills: <outdir>/og.png (1200x630) and
#             <outdir>/poster.png (1600x1600)
#
# Meaning of the pieces:
#   Core     the agreement: one immutable, content-addressed version (brilliant cut)
#   Heart    the verdict it carries (recoloured live by the page)
#   Cage     the canonical form every verifier recomputes; Joint_* are its vertices
#   Ring_*   three orbits, one per verdict (VALID, INVALID, INDETERMINATE)
#   Node_*   actors: Alice, her agent, Bob, Charlie
#   Shard_*  evidence: signatures and statuses that assemble into a result

import bpy
import bmesh
import math
import os
import random
import sys
from mathutils import Vector, Euler

argv = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
OUT = os.path.abspath(argv[0] if argv else ".")
RENDER = "--render" in argv
HDRI = "--hdri" in argv
random.seed(8)

bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene


# ------------------------------------------------------------------ helpers
def mat(name, base, metallic=0.0, rough=0.2, transmission=0.0, emission=None, strength=0.0, ior=1.45, coat=0.0):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    p = m.node_tree.nodes["Principled BSDF"]
    p.inputs["Base Color"].default_value = (*base, 1)
    p.inputs["Metallic"].default_value = metallic
    p.inputs["Roughness"].default_value = rough
    p.inputs["IOR"].default_value = ior
    p.inputs["Transmission Weight"].default_value = transmission
    p.inputs["Coat Weight"].default_value = coat
    if emission:
        p.inputs["Emission Color"].default_value = (*emission, 1)
        p.inputs["Emission Strength"].default_value = strength
    return m


M_GEM = mat("Gem", (0.92, 0.95, 1.0), rough=0.0, transmission=1.0, ior=2.0)
M_HEART = mat("Heart", (0.3, 0.45, 1.0), emission=(0.36, 0.5, 1.0), strength=6)
M_METAL = mat("Metal", (0.78, 0.8, 0.9), metallic=1.0, rough=0.18, coat=0.4)
M_RING = mat("Ring", (0.9, 0.91, 0.98), metallic=1.0, rough=0.1, coat=0.6)
M_NODE = mat("Node", (1.0, 1.0, 1.0), emission=(0.75, 0.82, 1.0), strength=8)
M_SHARD = mat("Shard", (0.85, 0.9, 1.0), rough=0.02, transmission=1.0, ior=1.6)


def assign(obj, material, smooth=False):
    obj.data.materials.clear()
    obj.data.materials.append(material)
    for poly in obj.data.polygons:
        poly.use_smooth = smooth
    return obj


def apply_modifiers(obj):
    bpy.context.view_layer.objects.active = obj
    for m in list(obj.modifiers):
        bpy.ops.object.modifier_apply(modifier=m.name)


def mesh_object(name, bm):
    me = bpy.data.meshes.new(name)
    bm.to_mesh(me)
    bm.free()
    o = bpy.data.objects.new(name, me)
    scene.collection.objects.link(o)
    return o


def ring_verts(bm, n, radius, z, phase=0.0):
    return [bm.verts.new((math.cos(phase + i * math.tau / n) * radius, math.sin(phase + i * math.tau / n) * radius, z)) for i in range(n)]


def bridge(bm, a, b):
    """Facets between two closed rings; b has the same count as a, or twice it."""
    n, m = len(a), len(b)
    if m == n:
        for i in range(n):
            bm.faces.new((a[i], a[(i + 1) % n], b[(i + 1) % n], b[i]))
    elif m == 2 * n:
        for i in range(n):
            bm.faces.new((a[i], b[2 * i + 1], b[2 * i]))
            bm.faces.new((a[i], a[(i + 1) % n], b[(2 * i + 2) % m], b[2 * i + 1]))
    else:
        raise ValueError((n, m))


# ------------------------------------------------------------------ core: a round brilliant
# Proportions after the classic brilliant: table 56 %, crown 15 %, pavilion 43 %.
R = 0.64
bm = bmesh.new()
t = math.tau / 16
table = ring_verts(bm, 8, R * 0.56, R * 0.30, 0.0)
crown = ring_verts(bm, 8, R * 0.80, R * 0.20, t)  # star / bezel corners
g_top = ring_verts(bm, 16, R, R * 0.035, 0.0)  # girdle
g_bot = ring_verts(bm, 16, R, -R * 0.035, 0.0)
pav = ring_verts(bm, 8, R * 0.55, -R * 0.40, t)  # pavilion mains
culet = bm.verts.new((0, 0, -R * 0.86))
bm.faces.new(table)
for i in range(8):  # star facets
    bm.faces.new((table[i], table[(i + 1) % 8], crown[i]))
for i in range(8):  # bezel (kite) facets
    bm.faces.new((table[(i + 1) % 8], crown[(i + 1) % 8], g_top[(2 * i + 2) % 16], crown[i]))
for i in range(8):  # upper girdle facets
    bm.faces.new((crown[i], g_top[(2 * i + 2) % 16], g_top[2 * i + 1]))
    bm.faces.new((crown[i], g_top[2 * i + 1], g_top[2 * i]))
for i in range(16):  # girdle band
    bm.faces.new((g_top[i], g_bot[i], g_bot[(i + 1) % 16], g_top[(i + 1) % 16]))
for i in range(8):  # lower girdle facets
    bm.faces.new((g_bot[2 * i + 1], g_bot[2 * i], pav[i]))
    bm.faces.new((g_bot[(2 * i + 2) % 16], g_bot[2 * i + 1], pav[i]))
for i in range(8):  # pavilion mains
    bm.faces.new((pav[i], g_bot[(2 * i + 2) % 16], pav[(i + 1) % 8], culet))
bmesh.ops.recalc_face_normals(bm, faces=bm.faces)
core = mesh_object("Core", bm)
core.rotation_euler = Euler((math.radians(-18), math.radians(12), 0))
assign(core, M_GEM)

bpy.ops.mesh.primitive_ico_sphere_add(subdivisions=3, radius=0.17)
heart = bpy.context.object
heart.name = "Heart"
assign(heart, M_HEART, smooth=True)

# ------------------------------------------------------------------ cage: rounded struts + joints
# One smooth cylinder per icosahedron edge, a sphere at every vertex.
bpy.ops.mesh.primitive_ico_sphere_add(subdivisions=1, radius=1.0)
ico = bpy.context.object
verts = [v.co.copy() for v in ico.data.vertices]
edges = [tuple(e.vertices) for e in ico.data.edges]
bpy.data.objects.remove(ico)
parts = []
for a, b in edges:
    va, vb = verts[a], verts[b]
    d = vb - va
    bpy.ops.mesh.primitive_cylinder_add(vertices=14, radius=0.009, depth=d.length, location=(va + vb) / 2)
    c = bpy.context.object
    c.rotation_euler = d.to_track_quat("Z", "Y").to_euler()
    parts.append(c)
bpy.ops.object.select_all(action="DESELECT")
for c in parts:
    c.select_set(True)
bpy.context.view_layer.objects.active = parts[0]
bpy.ops.object.transform_apply(location=True, rotation=True, scale=True)
bpy.ops.object.join()
cage = bpy.context.object
cage.name = "Cage"
assign(cage, M_METAL, smooth=True)
cage.data.shade_smooth() if hasattr(cage.data, "shade_smooth") else None
for i, co in enumerate(verts):
    bpy.ops.mesh.primitive_uv_sphere_add(segments=20, ring_count=10, radius=0.026, location=co)
    j = bpy.context.object
    j.name = f"Joint_{i:02d}"
    assign(j, M_METAL, smooth=True)
    j.parent = cage
    j.matrix_parent_inverse.identity()
cage.rotation_euler = Euler((0.3, 0.2, 0.5))

# ------------------------------------------------------------------ rings
RINGS = [
    ("Ring_Valid", 1.32, 0.016, (math.radians(72), 0, math.radians(10))),
    ("Ring_Invalid", 1.54, 0.012, (math.radians(-18), math.radians(58), 0)),
    ("Ring_Indeterminate", 1.76, 0.010, (math.radians(35), math.radians(-40), math.radians(80))),
]
rings = []
for name, Rr, r, rot in RINGS:
    bpy.ops.mesh.primitive_torus_add(major_radius=Rr, minor_radius=r, major_segments=144, minor_segments=12)
    ring = bpy.context.object
    ring.name = name
    ring.rotation_euler = Euler(rot)
    assign(ring, M_RING, smooth=True)
    rings.append((ring, Rr))

    # A hairline companion band, and dial ticks every 15 degrees.
    bpy.ops.mesh.primitive_torus_add(major_radius=Rr - 0.045, minor_radius=r * 0.28, major_segments=144, minor_segments=6)
    band = bpy.context.object
    band.name = name + "_Band"
    assign(band, M_METAL, smooth=True)
    ticks = [band]
    for k in range(24):
        a = k * math.tau / 24
        length = 0.1 if k % 6 == 0 else 0.045
        bpy.ops.mesh.primitive_cube_add(size=1)
        tk = bpy.context.object
        tk.scale = (length, 0.007, 0.007)
        tk.location = (math.cos(a) * (Rr + length / 2 + 0.025), math.sin(a) * (Rr + length / 2 + 0.025), 0)
        tk.rotation_euler = Euler((0, 0, a))
        bv = tk.modifiers.new("bevel", "BEVEL")
        bv.width = 0.0025
        bv.segments = 2
        apply_modifiers(tk)
        ticks.append(tk)
    bpy.ops.object.select_all(action="DESELECT")
    for tk in ticks:
        tk.select_set(True)
    bpy.context.view_layer.objects.active = band
    bpy.ops.object.transform_apply(location=True, rotation=True, scale=True)
    bpy.ops.object.join()
    det = bpy.context.object
    det.name = name + "_Ticks"
    det.parent = ring
    det.matrix_parent_inverse.identity()

# ------------------------------------------------------------------ actors
ACTORS = [("Node_Alice", 0, 0.4), ("Node_Agent", 0, 2.1), ("Node_Bob", 1, 3.6), ("Node_Charlie", 2, 5.2)]
for name, ri, angle in ACTORS:
    ring, Rr = rings[ri]
    bm = bmesh.new()
    s = 0.07
    vs = [bm.verts.new(Vector(p) * s) for p in [(1, 0, 0), (-1, 0, 0), (0, 1, 0), (0, -1, 0), (0, 0, 1.5), (0, 0, -1.5)]]
    for a, b in [(0, 2), (2, 1), (1, 3), (3, 0)]:
        bm.faces.new((vs[a], vs[b], vs[4]))
        bm.faces.new((vs[b], vs[a], vs[5]))
    node = mesh_object(name, bm)
    assign(node, M_NODE)
    node.parent = ring
    node.location = (math.cos(angle) * Rr, math.sin(angle) * Rr, 0)
    # A small halo ring around each actor.
    bpy.ops.mesh.primitive_torus_add(major_radius=0.13, minor_radius=0.004, major_segments=64, minor_segments=6)
    h = bpy.context.object
    h.name = name + "_Halo"
    assign(h, M_METAL, smooth=True)
    h.parent = node
    h.matrix_parent_inverse.identity()
    h.rotation_euler = Euler((math.radians(70), 0, 0))

# ------------------------------------------------------------------ shards
# Evidence fragments: half rough nuggets, half hexagonal quartz points.
for i in range(84):
    if i % 2:
        bpy.ops.mesh.primitive_cylinder_add(vertices=6, radius=1, depth=2.2)
        sh = bpy.context.object
        bm = bmesh.new()
        bm.from_mesh(sh.data)
        top = [v for v in bm.verts if v.co.z > 0]
        c = sum((v.co for v in top), Vector()) / len(top)
        tip = bmesh.ops.poke(bm, faces=[f for f in bm.faces if f.normal.z > 0.9])["verts"]
        for v in tip:
            v.co.z += 1.3
        bm.to_mesh(sh.data)
        bm.free()
        size = random.uniform(0.014, 0.04)
        sh.scale = (size, size, size * random.uniform(0.9, 1.6))
    else:
        bpy.ops.mesh.primitive_ico_sphere_add(subdivisions=0, radius=1)
        sh = bpy.context.object
        bm = bmesh.new()
        bm.from_mesh(sh.data)
        for v in bm.verts:
            v.co *= random.uniform(0.6, 1.25)
        bm.to_mesh(sh.data)
        bm.free()
        size = random.uniform(0.02, 0.065)
        sh.scale = (size, size * random.uniform(0.6, 2.0), size)
    sh.name = f"Shard_{i:02d}"
    d = Vector((random.gauss(0, 1), random.gauss(0, 1), random.gauss(0, 1))).normalized()
    sh.location = d * random.uniform(2.0, 3.3)
    sh.rotation_euler = Euler((random.uniform(0, 6.3), random.uniform(0, 6.3), random.uniform(0, 6.3)))
    bpy.ops.object.transform_apply(location=False, rotation=False, scale=True)
    assign(sh, M_SHARD)

# ------------------------------------------------------------------ export
bpy.ops.object.select_all(action="SELECT")
bpy.ops.export_scene.gltf(
    filepath=f"{OUT}/ward.glb", export_format="GLB", export_apply=True,
    export_yup=True, export_lights=False, export_cameras=False,
)
print("wrote", f"{OUT}/ward.glb")

if not (HDRI or RENDER):
    sys.exit(0)

# ------------------------------------------------------------------ cycles setup
scene.render.engine = "CYCLES"
scene.cycles.use_denoising = True
scene.view_settings.view_transform = "AgX"
try:
    scene.cycles.device = "GPU"
    prefs = bpy.context.preferences.addons["cycles"].preferences
    prefs.compute_device_type = "METAL"
    prefs.get_devices()
    for dev in prefs.devices:
        dev.use = True
except Exception as e:
    print("GPU unavailable:", e)
    scene.cycles.device = "CPU"


# ------------------------------------------------------------------ studio HDRI
# Soft boxes on a dark dome, rendered from the origin with an equirectangular
# camera. The gem and the metal get their highlights from these shapes.
def softbox(name, loc, size, color, strength, look=(0, 0, 0)):
    bpy.ops.mesh.primitive_plane_add(size=1, location=loc)
    p = bpy.context.object
    p.name = name
    p.scale = (size[0], size[1], 1)
    p.rotation_euler = (Vector(look) - Vector(loc)).to_track_quat("Z", "Y").to_euler()
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    nt = m.node_tree
    nt.nodes.clear()
    em = nt.nodes.new("ShaderNodeEmission")
    em.inputs["Color"].default_value = (*color, 1)
    em.inputs["Strength"].default_value = strength
    out = nt.nodes.new("ShaderNodeOutputMaterial")
    nt.links.new(em.outputs[0], out.inputs[0])
    p.data.materials.append(m)
    return p


studio = [
    softbox("SB_Top", (0, 0, 9), (4.5, 2.2), (0.86, 0.9, 1.0), 5.0),
    softbox("SB_Key", (7, -6, 3), (3.5, 6), (0.72, 0.78, 1.0), 9.0),
    softbox("SB_Violet", (-8, -2, 1.5), (1.2, 8), (0.82, 0.52, 1.0), 10.0),
    softbox("SB_Teal", (3, 8, 0.5), (1.0, 7), (0.4, 1.0, 0.85), 7.0),
    softbox("SB_Rim", (-4, 7, 5), (5, 1.2), (0.56, 0.64, 1.0), 9.0),
    softbox("SB_Floor", (0, 0, -7), (9, 9), (0.05, 0.06, 0.11), 0.25),
    softbox("SB_Strip", (0, -9, 0.2), (12, 0.25), (1.0, 1.0, 1.0), 14.0),
]

world = bpy.data.worlds.new("World")
scene.world = world
world.use_nodes = True
world.node_tree.nodes["Background"].inputs["Color"].default_value = (0.006, 0.007, 0.014, 1)

if HDRI:
    hidden = [o for o in scene.objects if not o.name.startswith("SB_")]
    for o in hidden:
        o.hide_render = True
    cam_data = bpy.data.cameras.new("Pano")
    cam_data.type = "PANO"
    try:
        cam_data.panorama_type = "EQUIRECTANGULAR"
    except AttributeError:
        cam_data.cycles.panorama_type = "EQUIRECTANGULAR"
    pano = bpy.data.objects.new("Pano", cam_data)
    scene.collection.objects.link(pano)
    pano.rotation_euler = (math.radians(90), 0, 0)
    scene.camera = pano
    scene.render.resolution_x, scene.render.resolution_y = 2048, 1024
    scene.cycles.samples = 64
    scene.view_settings.view_transform = "Standard"
    scene.render.image_settings.file_format = "HDR"
    scene.render.filepath = f"{OUT}/studio.hdr"
    bpy.ops.render.render(write_still=True)
    print("wrote", f"{OUT}/studio.hdr")
    for o in hidden:
        o.hide_render = False
    scene.view_settings.view_transform = "AgX"

if not RENDER:
    sys.exit(0)

# ------------------------------------------------------------------ film stills
# The soft boxes stay out of frame but light the scene; the world uses the HDRI.
for o in studio:
    o.visible_camera = False
if os.path.exists(f"{OUT}/studio.hdr"):
    nt = world.node_tree
    env = nt.nodes.new("ShaderNodeTexEnvironment")
    env.image = bpy.data.images.load(f"{OUT}/studio.hdr")
    lp = nt.nodes.new("ShaderNodeLightPath")
    mix = nt.nodes.new("ShaderNodeMixShader")
    bg_cam = nt.nodes.new("ShaderNodeBackground")
    bg_cam.inputs["Color"].default_value = (0.004, 0.005, 0.011, 1)
    bg_env = nt.nodes["Background"]
    bg_env.inputs["Strength"].default_value = 0.35
    nt.links.new(env.outputs[0], bg_env.inputs["Color"])
    nt.links.new(lp.outputs["Is Camera Ray"], mix.inputs[0])
    nt.links.new(bg_env.outputs[0], mix.inputs[1])
    nt.links.new(bg_cam.outputs[0], mix.inputs[2])
    nt.links.new(mix.outputs[0], nt.nodes["World Output"].inputs[0])

cam_data = bpy.data.cameras.new("Cam")
cam_data.lens = 85
cam_data.dof.use_dof = True
cam_data.dof.aperture_fstop = 1.8
cam_data.dof.aperture_blades = 7
cam = bpy.data.objects.new("Cam", cam_data)
scene.collection.objects.link(cam)
scene.camera = cam
scene.cycles.samples = 384
scene.cycles.max_bounces = 24
scene.cycles.transmission_bounces = 24
scene.cycles.glossy_bounces = 12
scene.cycles.caustics_refractive = True
scene.view_settings.look = "AgX - Punchy"
scene.render.film_transparent = False


def shoot(path, w, h, loc, shift_x=0.0, focus=None):
    scene.render.resolution_x, scene.render.resolution_y = w, h
    scene.render.image_settings.file_format = "PNG"
    cam.location = loc
    cam.rotation_euler = (Vector((0, 0, 0)) - Vector(loc)).to_track_quat("-Z", "Y").to_euler()
    cam_data.shift_x = shift_x
    cam_data.dof.focus_distance = focus or Vector(loc).length
    scene.render.filepath = path
    bpy.ops.render.render(write_still=True)
    print("wrote", path)


shoot(f"{OUT}/og.png", 1200, 630, (8.4, -7.9, 2.9), shift_x=-0.2)
shoot(f"{OUT}/poster.png", 1600, 1600, (6.9, -6.6, 2.4))
