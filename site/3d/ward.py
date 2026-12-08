# Warded website: the "Ward" scene.
#
# Run headless with Blender 4.2+:
#   blender --background --factory-startup --python site/3d/ward.py -- <outdir> [--render]
#
# Writes <outdir>/ward.glb (loaded by the site with three.js) and, with
# --render, Cycles stills: <outdir>/og.png (1200x630) and <outdir>/poster.png.
#
# Meaning of the pieces:
#   Core    the agreement: one immutable, content-addressed version
#   Heart   the verdict it carries (recoloured live by the page)
#   Cage    the canonical form every verifier recomputes
#   Ring_*  three orbits, one per verdict (VALID, INVALID, INDETERMINATE)
#   Node_*  actors: Alice, her agent, Bob, Charlie
#   Shard_* evidence: signatures and statuses that assemble into a result

import bpy
import bmesh
import math
import random
import sys
from mathutils import Vector, Euler

argv = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
OUT = argv[0] if argv else "."
RENDER = "--render" in argv
random.seed(8)

# ---------------------------------------------------------------- reset
bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene


def mat(name, base, metallic=0.0, rough=0.2, transmission=0.0, emission=None, strength=0.0, ior=1.45):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    p = m.node_tree.nodes["Principled BSDF"]
    p.inputs["Base Color"].default_value = (*base, 1)
    p.inputs["Metallic"].default_value = metallic
    p.inputs["Roughness"].default_value = rough
    p.inputs["IOR"].default_value = ior
    p.inputs["Transmission Weight"].default_value = transmission
    if emission:
        p.inputs["Emission Color"].default_value = (*emission, 1)
        p.inputs["Emission Strength"].default_value = strength
    return m


M_GLASS = mat("Glass", (0.86, 0.9, 1.0), rough=0.04, transmission=1.0, ior=1.5)
M_HEART = mat("Heart", (0.3, 0.45, 1.0), emission=(0.25, 0.4, 1.0), strength=4)
M_CAGE = mat("Cage", (0.75, 0.78, 0.9), metallic=1.0, rough=0.25)
M_RING = mat("Ring", (0.92, 0.93, 1.0), metallic=1.0, rough=0.12)
M_NODE = mat("Node", (1.0, 1.0, 1.0), emission=(0.75, 0.82, 1.0), strength=6)
M_SHARD = mat("Shard", (0.8, 0.85, 1.0), rough=0.08, transmission=0.85, ior=1.45)


def link(obj, material, smooth=False):
    obj.data.materials.clear()
    obj.data.materials.append(material)
    for poly in obj.data.polygons:
        poly.use_smooth = smooth
    return obj


def apply_modifiers(obj):
    bpy.context.view_layer.objects.active = obj
    for m in list(obj.modifiers):
        bpy.ops.object.modifier_apply(modifier=m.name)


# ---------------------------------------------------------------- core
# A faceted gem: icosphere with every other vertex pushed out, so the
# silhouette reads as cut crystal rather than a ball.
bpy.ops.mesh.primitive_ico_sphere_add(subdivisions=2, radius=0.62)
core = bpy.context.object
core.name = "Core"
bm = bmesh.new()
bm.from_mesh(core.data)
for i, v in enumerate(bm.verts):
    v.co *= 1.0 + (0.16 if i % 3 == 0 else -0.04)
bm.to_mesh(core.data)
bm.free()
bpy.ops.object.modifier_add(type="DECIMATE")
core.modifiers[-1].decimate_type = "DISSOLVE"
core.modifiers[-1].angle_limit = math.radians(9)
apply_modifiers(core)
link(core, M_GLASS)

bpy.ops.mesh.primitive_ico_sphere_add(subdivisions=3, radius=0.24)
heart = bpy.context.object
heart.name = "Heart"
link(heart, M_HEART, smooth=True)

# ---------------------------------------------------------------- cage
bpy.ops.mesh.primitive_ico_sphere_add(subdivisions=1, radius=0.98)
cage = bpy.context.object
cage.name = "Cage"
cage.rotation_euler = Euler((0.3, 0.2, 0.5))
w = cage.modifiers.new("wire", "WIREFRAME")
w.thickness = 0.011
w.use_even_offset = True
apply_modifiers(cage)
link(cage, M_CAGE, smooth=True)

# ---------------------------------------------------------------- rings
RINGS = [
    ("Ring_Valid", 1.30, 0.014, (math.radians(72), 0, math.radians(10))),
    ("Ring_Invalid", 1.52, 0.010, (math.radians(-18), math.radians(58), 0)),
    ("Ring_Indeterminate", 1.74, 0.008, (math.radians(35), math.radians(-40), math.radians(80))),
]
rings = []
for name, R, r, rot in RINGS:
    bpy.ops.mesh.primitive_torus_add(major_radius=R, minor_radius=r, major_segments=160, minor_segments=12)
    ring = bpy.context.object
    ring.name = name
    ring.rotation_euler = Euler(rot)
    link(ring, M_RING, smooth=True)
    rings.append((ring, R))

    # Tick marks around the ring, like a dial: every 15 degrees.
    ticks = []
    for k in range(24):
        a = k * math.tau / 24
        bpy.ops.mesh.primitive_cube_add(size=1)
        t = bpy.context.object
        long = 0.09 if k % 6 == 0 else 0.04
        t.scale = (long, 0.006, 0.006)
        t.location = (math.cos(a) * (R + long / 2 + 0.02), math.sin(a) * (R + long / 2 + 0.02), 0)
        t.rotation_euler = Euler((0, 0, a))
        ticks.append(t)
    bpy.ops.object.select_all(action="DESELECT")
    for t in ticks:
        t.select_set(True)
    bpy.context.view_layer.objects.active = ticks[0]
    bpy.ops.object.transform_apply(location=True, rotation=True, scale=True)
    bpy.ops.object.join()
    tk = bpy.context.object
    tk.name = name + "_Ticks"
    link(tk, M_CAGE)
    tk.parent = ring
    tk.matrix_parent_inverse = ring.matrix_world.inverted()

# ---------------------------------------------------------------- actors
# Octahedral nodes riding the rings, children of their ring so they orbit with it.
ACTORS = [("Node_Alice", 0, 0.4), ("Node_Agent", 0, 2.1), ("Node_Bob", 1, 3.6), ("Node_Charlie", 2, 5.2)]
for name, ri, angle in ACTORS:
    ring, R = rings[ri]
    bm = bmesh.new()
    s = 0.075
    pts = [Vector(p) * s for p in [(1, 0, 0), (-1, 0, 0), (0, 1, 0), (0, -1, 0), (0, 0, 1.4), (0, 0, -1.4)]]
    vs = [bm.verts.new(p) for p in pts]
    for a, b in [(0, 2), (2, 1), (1, 3), (3, 0)]:
        bm.faces.new((vs[a], vs[b], vs[4]))
        bm.faces.new((vs[b], vs[a], vs[5]))
    me = bpy.data.meshes.new(name)
    bm.to_mesh(me)
    bm.free()
    node = bpy.data.objects.new(name, me)
    scene.collection.objects.link(node)
    link(node, M_NODE)
    node.parent = ring
    node.location = (math.cos(angle) * R, math.sin(angle) * R, 0)

# ---------------------------------------------------------------- shards
# Evidence fragments in a loose shell. The page flies them in on scroll.
for i in range(72):
    bpy.ops.mesh.primitive_ico_sphere_add(subdivisions=0, radius=1)
    sh = bpy.context.object
    sh.name = f"Shard_{i:02d}"
    bm = bmesh.new()
    bm.from_mesh(sh.data)
    for v in bm.verts:
        v.co *= random.uniform(0.6, 1.25)
    bm.to_mesh(sh.data)
    bm.free()
    size = random.uniform(0.018, 0.07)
    sh.scale = (size, size * random.uniform(0.6, 2.2), size)
    d = Vector((random.gauss(0, 1), random.gauss(0, 1), random.gauss(0, 1))).normalized()
    sh.location = d * random.uniform(2.0, 3.2)
    sh.rotation_euler = Euler((random.uniform(0, 6.3), random.uniform(0, 6.3), random.uniform(0, 6.3)))
    bpy.ops.object.transform_apply(location=False, rotation=False, scale=True)
    link(sh, M_SHARD)

# ---------------------------------------------------------------- export
bpy.ops.object.select_all(action="SELECT")
bpy.ops.export_scene.gltf(
    filepath=f"{OUT}/ward.glb",
    export_format="GLB",
    export_apply=True,
    export_yup=True,
    export_lights=False,
    export_cameras=False,
)
print("wrote", f"{OUT}/ward.glb")

if not RENDER:
    sys.exit(0)

# ---------------------------------------------------------------- render
world = bpy.data.worlds.new("World")
scene.world = world
world.use_nodes = True
bg = world.node_tree.nodes["Background"]
bg.inputs["Color"].default_value = (0.004, 0.005, 0.012, 1)
bg.inputs["Strength"].default_value = 1.0


def area(name, loc, color, energy, size):
    d = bpy.data.lights.new(name, "AREA")
    d.color = color
    d.energy = energy
    d.size = size
    o = bpy.data.objects.new(name, d)
    scene.collection.objects.link(o)
    o.location = loc
    o.rotation_euler = (Vector((0, 0, 0)) - Vector(loc)).to_track_quat("-Z", "Y").to_euler()


area("Key", (3.5, -3.0, 3.2), (0.62, 0.7, 1.0), 900, 2.5)
area("Rim", (-3.8, 2.6, 1.0), (1.0, 0.45, 0.85), 700, 3.0)
area("Fill", (0.0, -4.5, -2.5), (0.35, 0.95, 0.85), 260, 4.0)

cam_data = bpy.data.cameras.new("Cam")
cam_data.lens = 70
cam_data.dof.use_dof = True
cam_data.dof.aperture_fstop = 2.2
cam = bpy.data.objects.new("Cam", cam_data)
scene.collection.objects.link(cam)
scene.camera = cam
cam_data.dof.focus_distance = 8.2

scene.render.engine = "CYCLES"
scene.cycles.samples = 96
scene.cycles.use_denoising = True
scene.view_settings.view_transform = "AgX"
scene.view_settings.look = "AgX - Punchy"
try:
    scene.cycles.device = "GPU"
    prefs = bpy.context.preferences.addons["cycles"].preferences
    prefs.compute_device_type = "METAL"
    prefs.get_devices()
    for dev in prefs.devices:
        dev.use = True
except Exception as e:  # CPU fallback
    print("GPU unavailable:", e)
    scene.cycles.device = "CPU"


def shoot(path, w, h, loc, target=(0, 0, 0), shift_x=0.0):
    scene.render.resolution_x = w
    scene.render.resolution_y = h
    cam.location = loc
    cam.rotation_euler = (Vector(target) - Vector(loc)).to_track_quat("-Z", "Y").to_euler()
    cam_data.shift_x = shift_x
    scene.render.filepath = path
    bpy.ops.render.render(write_still=True)
    print("wrote", path)


shoot(f"{OUT}/og.png", 1200, 630, (7.6, -7.3, 3.1), shift_x=-0.22)
shoot(f"{OUT}/poster.png", 1200, 1200, (5.8, -5.6, 2.6))
