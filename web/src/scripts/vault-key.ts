export type Point = [number, number];
type Vec = [number, number, number];
export interface Camera {
  azimuth: number;
  elevation: number;
}

const zoom = 1.58026 * Math.sqrt(1.6);

const size = 1.2;
const thickness = 3.8;
const light = unit([-0.55, -0.35, 1]);

function unit(v: Vec): Vec {
  const length = Math.hypot(...v);
  return [v[0] / length, v[1] / length, v[2] / length];
}

function dot(a: Vec, b: Vec) {
  return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

function arc(cx: number, cy: number, radius: number, from: number, to: number, steps: number): Point[] {
  return Array.from({ length: steps + 1 }, (_, i) => {
    const a = from + (to - from) * (i / steps);
    return [cx + radius * Math.cos(a), cy + radius * Math.sin(a)];
  });
}

const neck = Math.asin(5.2 / 13.5);
const outline: Point[] = [
  ...arc(1, -38.4, 1.4, 0, -Math.PI / 2, 4),
  ...arc(-1, -38.4, 1.4, -Math.PI / 2, -Math.PI, 4),
  [-2.4, 3], [-4, 3], [-4, 5.2], [-2.8, 5.2], [-2.8, 6.6], [-5.2, 6.6], [-5.2, 10.4],
  ...arc(0, 23.5, 13.5, -Math.PI / 2 - neck, -Math.PI * 2.5 + neck, 40).slice(1, -1),
  [5.2, 10.4], [5.2, 6.6], [2.8, 6.6], [2.8, 5.2], [4, 5.2], [4, 3], [2.4, 3],
  [2.4, -13], [8.8, -13], [8.8, -18], [6.2, -18], [6.2, -22.5], [8.8, -22.5], [8.8, -28.5], [5.4, -28.5], [5.4, -32.5], [2.4, -32.5],
];
const ring: Point[] = arc(0, 23.5, 6.8, 0, -2 * Math.PI, 24).slice(0, -1);

function axes(angle: number) {
  const turn = (angle * Math.PI) / 180;
  const across: Vec = [size * Math.sin(turn), size * Math.cos(turn), 0];
  const through: Vec = [-size * Math.cos(turn), size * Math.sin(turn), 0];
  return { across, through };
}

export function project([x, y, z]: Vec, { azimuth, elevation }: Camera): Point {
  const [a, e] = [(azimuth * Math.PI) / 180, (elevation * Math.PI) / 180];
  return [(x * Math.sin(a) - y * Math.cos(a)) * zoom, ((x * Math.cos(a) + y * Math.sin(a)) * Math.sin(e) - z * Math.cos(e)) * zoom];
}

function viewOf({ azimuth, elevation }: Camera): Vec {
  const [a, e] = [(azimuth * Math.PI) / 180, (elevation * Math.PI) / 180];
  return [Math.cos(a) * Math.cos(e), Math.sin(a) * Math.cos(e), Math.sin(e)];
}

export function planeMatrix(camera: Camera) {
  const [[xa, xb], [ya, yb]] = [project([1, 0, 0], camera), project([0, 1, 0], camera)];
  return `matrix(${round(xa)} ${round(xb)} ${round(ya)} ${round(yb)} 0 0)`;
}

const round = (n: number) => Math.round(n * 100) / 100;
export const path = (points: Point[]) => `M${points.map(([x, y]) => `${round(x)} ${round(y)}`).join('L')}Z`;

function tone(shade: number) {
  const level = Math.round(52 + 140 * shade);
  return `rgb(${level} ${level + 1} ${Math.round(level * 0.94)})`;
}

function above(loop: Point[], floor: number): Point[] {
  return loop.flatMap((a, i) => {
    const b = loop[(i + 1) % loop.length];
    const cross: Point[] = (a[1] >= floor) !== (b[1] >= floor) ? [[a[0] + ((b[0] - a[0]) * (floor - a[1])) / (b[1] - a[1]), floor]] : [];
    return a[1] >= floor ? [a, ...cross] : cross;
  });
}

export function keyMarkup(angle: number, camera: Camera, fill: string, lift: number) {
  const view = viewOf(camera);
  const shape = above(outline, lift / (size * Math.cos((camera.elevation * Math.PI) / 180) * zoom));
  const flat = (v: Vec) => project(v, camera);
  const { across, through } = axes(angle);
  const front = thickness / 2;
  const at = (u: number, v: number, w: number): Vec => [
    across[0] * u + through[0] * w,
    across[1] * u + through[1] * w,
    size * v,
  ];
  const faces: { depth: number; d: string; fill: string }[] = [];
  const walls = (loop: Point[], inner: boolean) => loop.forEach((a, i) => {
    const b = loop[(i + 1) % loop.length];
    const edge = [-(b[1] - a[1]), b[0] - a[0]];
    const out = at(edge[0], edge[1], 0);
    const normal = unit(inner ? [-out[0], -out[1], -out[2]] : out);
    if (dot(normal, view) <= 0.02) return;
    const quad = [at(a[0], a[1], -front), at(b[0], b[1], -front), at(b[0], b[1], front), at(a[0], a[1], front)];
    const fill = tone(0.28 + 0.6 * Math.max(0, dot(normal, light)));
    faces.push({ depth: dot(at((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, 0), view), d: path(quad.map(flat)), fill });
  });
  walls(shape, false);
  walls(ring, true);
  faces.sort((a, b) => a.depth - b.depth);
  const face = path(shape.map(([u, v]) => flat(at(u, v, front)))) + path(ring.map(([u, v]) => flat(at(u, v, front))));
  return faces.map(({ d, fill }) => `<path fill="${fill}" stroke="${fill}" stroke-width=".35" stroke-linejoin="round" d="${d}"/>`).join('')
    + `<path fill-rule="evenodd" fill="url(#${fill})" d="${face}"/>`
    + `<path fill="none" stroke="#f4f5ec" stroke-opacity=".5" stroke-width=".5" stroke-linejoin="round" d="${face}"/>`;
}

export function shadowAngle(angle: number) {
  return 90 - angle;
}
