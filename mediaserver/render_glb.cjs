'use strict';

// Single-use, offline orthographic poster renderer. Read a validated GLB from
// stdin and emit only packed RGB pixels. No browser, GPU or display required.
const fs = require('node:fs');
const {NodeIO, getBounds} = require('@gltf-transform/core');
const {KHRMeshQuantization, KHRTextureTransform} = require('@gltf-transform/extensions');
const {mat4, vec3} = require('gl-matrix');
const sharp = require('sharp');

const size = Number(process.argv[2]);
const pixels = Buffer.alloc(size * size * 3, 240);
const depth = new Float32Array(size * size).fill(-Infinity);
sharp.cache(false);

// Frame the transformed scene with a slight three-quarter view. The projected
// corners of the world bounding box bound every vertex, including thin objects.
function camera(scene) {
    const {min, max} = getBounds(scene);
    const view = mat4.create();
    mat4.rotateX(view, view, 0.17);
    mat4.rotateY(view, view, -0.32);
    const centre = vec3.lerp([], min, max, 0.5);
    mat4.translate(view, view, vec3.negate([], centre));
    const extent = vec3.subtract([], max, min);
    const span = axis => extent.reduce((total, length, i) =>
        total + length * Math.abs(view[axis + 4 * i]), 0);
    const scale = 0.92 * size / Math.max(span(0), span(1));
    if (!Number.isFinite(scale)) throw Error('Empty scene');
    const screen = mat4.fromTranslation(mat4.create(), [size / 2, size / 2, 0]);
    mat4.scale(screen, screen, [scale, -scale, scale]);
    return mat4.multiply(screen, screen, view);
}

// Decode base color once per texture. Limit decoded working resolution to twice
// poster size. UV offsets, rotation and scale include gltfpack quantization.
const textures = new Map();
async function material(primitive) {
    const mat = primitive.getMaterial();
    const factor = mat?.getBaseColorFactor() ?? [0.75, 0.75, 0.75, 1];
    const color = factor.map(v => Math.pow(v, 1 / 2.2));
    const texture = mat?.getBaseColorTexture();
    if (!texture) return {color};
    if (!textures.has(texture)) {
        const image = await sharp(texture.getImage(), {limitInputPixels: 4096 ** 2})
            .resize(size * 2, size * 2, {fit: 'inside', withoutEnlargement: true})
            .removeAlpha().toColourspace('srgb').raw().toBuffer({resolveWithObject: true});
        textures.set(texture, image);
    }
    const info = mat.getBaseColorTextureInfo();
    const transform = info.getExtension('KHR_texture_transform');
    const coord = transform?.getTexCoord() ?? info.getTexCoord();
    const uv = primitive.getAttribute('TEXCOORD_' + coord);
    const [sx, sy] = transform?.getScale() ?? [1, 1];
    const [ox, oy] = transform?.getOffset() ?? [0, 0];
    const angle = transform?.getRotation() ?? 0;
    const c = Math.cos(angle), s = Math.sin(angle);
    const {data, info: {width, height}} = textures.get(texture);
    const wrapS = info.getWrapS(), wrapT = info.getWrapT();
    return {
        color, image: data,
        uvAt(index) {
            const [u, v] = uv.getElement(index, []);
            return [ox + c * sx * u - s * sy * v, oy + s * sx * u + c * sy * v];
        },
        sample(u, v) {
            return 3 * (texel(v, height, wrapT) * width + texel(u, width, wrapS));
        },
    };
}

// glTF sampler constants for CLAMP_TO_EDGE, MIRRORED_REPEAT and default REPEAT.
function texel(value, length, wrap) {
    if (wrap === 33071) value = Math.min(1, Math.max(0, value));
    else if (wrap === 33648) value = Math.abs(value - 2 * Math.round(value / 2));
    else value -= Math.floor(value);
    return Math.min(length - 1, Math.floor(value * length));
}

// Orthographic projection permits linear barycentric interpolation of depth
// and UVs. Shade both sides so open scan surfaces remain visible.
function triangle(a, b, c, mat) {
    const ab = vec3.subtract([], b, a), ac = vec3.subtract([], c, a);
    const normal = vec3.cross([], ab, ac);
    const area = normal[2];
    if (!area) return;
    const light = 0.6 + 0.4 * Math.abs(vec3.dot(normal, [-0.32, -0.45, 0.83])) / vec3.length(normal);
    const x0 = Math.max(0, Math.ceil(Math.min(a[0], b[0], c[0])));
    const x1 = Math.min(size - 1, Math.max(a[0], b[0], c[0]));
    const y0 = Math.max(0, Math.ceil(Math.min(a[1], b[1], c[1])));
    const y1 = Math.min(size - 1, Math.max(a[1], b[1], c[1]));
    for (let y = y0; y <= y1; y++) {
        for (let x = x0; x <= x1; x++) {
            const u = ((x - a[0]) * ac[1] - (y - a[1]) * ac[0]) / area;
            const v = (ab[0] * (y - a[1]) - ab[1] * (x - a[0])) / area;
            if (u < 0 || v < 0 || u + v > 1) continue;
            const z = a[2] + u * ab[2] + v * ac[2];
            const p = y * size + x;
            if (z <= depth[p]) continue;
            depth[p] = z;
            let sample = 0;
            if (mat.image) {
                sample = mat.sample(
                    (1 - u - v) * a[3] + u * b[3] + v * c[3],
                    (1 - u - v) * a[4] + u * b[4] + v * c[4],
                );
            }
            for (let k = 0; k < 3; k++) {
                pixels[3 * p + k] = Math.min(255, (mat.image?.[sample + k] ?? 255) * mat.color[k] * light);
            }
        }
    }
}

async function render() {
    const io = new NodeIO().registerExtensions([KHRMeshQuantization, KHRTextureTransform]);
    const doc = await io.readBinary(fs.readFileSync(0));
    const scene = doc.getRoot().listScenes()[0];
    const view = camera(scene);
    for (const node of doc.getRoot().listNodes()) {
        if (!node.getMesh()) continue;
        const world = mat4.multiply([], view, node.getWorldMatrix());
        for (const primitive of node.getMesh().listPrimitives()) {
            const mat = await material(primitive);
            const positions = primitive.getAttribute('POSITION');
            const indices = primitive.getIndices();
            const vertex = i => {
                const id = indices ? indices.getScalar(i) : i;
                const p = vec3.transformMat4([], positions.getElement(id, []), world);
                if (mat.uvAt) p.push(...mat.uvAt(id));
                return p;
            };
            const count = indices?.getCount() ?? positions.getCount();
            for (let i = 0; i < count; i += 3) triangle(vertex(i), vertex(i + 1), vertex(i + 2), mat);
        }
    }
    if (!depth.some(Number.isFinite)) throw Error('No visible triangles');
    fs.writeFileSync(1, pixels);
}

render().catch(() => { process.exitCode = 1; });
