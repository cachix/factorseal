import * as k from '../lib/anatomy/iso-kit';
import type { Plan, Point3, Projection, SolidPaths } from '../lib/anatomy/iso-kit';
import { keyMarkup, planeMatrix, type Camera } from './vault-key';

export type View = Projection & Camera;

export interface Callout {
  text: string;
  part: string;
  at: Point3;
  area: Plan;
}

export interface Shape {
  name: string;
  width: number;
  height: number;
  front: Camera;
  side: Camera;
  slide: Point3;
  anchor: Point3;
  outline: Point3[];
  shell: Plan;
  tray: { top: number; floor: number; bottom: number };
  wall: number;
  keyAt: Point3;
  keyScale: number;
  surface: number;
  callouts: Callout[];
  stagger: boolean;
  guides: boolean;
  focus?: Point3[];
  pan?: number;
  inside: (P: View) => string;
  cover: (P: View) => string;
  cable: (move: (point: Point3) => Point3) => Point3[];
}

export interface Device extends Shape {
  start: Projection;
  finish: Projection;
}

export const raised = -92;
export const round = (value: number) => Math.round(value * 100) / 100;
export const centre = ({ x, y, w, d }: Plan, z: number): Point3 => [x + w / 2, y + d / 2, z];
export const line = (d: string, className: string) => `<path class="iso-line ${className}" d="${d}"/>`;
export const solid = (paths: SolidPaths, className: string, bevel = false) => k.solidSvg(paths, { className, crease: bevel ? 'faint' : 'none' });
const mix = (from: number, to: number, t: number) => from + (to - from) * t;
const clamp = (value: number, from: number, to: number) => Math.min(1, Math.max(0, (value - from) / (to - from)));
const offset = (projection: Projection, by: number): Projection => ({ ...projection, origin: [projection.origin[0] + by, projection.origin[1]] });
const shifted = ([dx, dy, dz]: Point3, t: number) => ([x, y, z]: Point3): Point3 => [x + dx * t, y + dy * t, z + dz * t];

export function device(shape: Shape): Device {
  const { outline, shell, tray, slide, width, height, front, side, stagger, focus, pan = 0 } = shape;
  const assembled = [...outline, ...k.boxCorners(shell, tray.bottom, tray.top)];
  const apart = [...outline, ...k.boxCorners(shell, tray.bottom, tray.top).map(shifted(slide, 1))];
  return {
    ...shape,
    start: k.fitProjection(assembled, width, height, { pad: width * 0.04, ...front }),
    finish: offset(k.fitProjection(focus ?? apart, width, height, { pad: width * 0.02, headroom: stagger ? height * 0.14 : 0, ...side }), pan),
  };
}

export function cameraAt({ front, side, start, finish, anchor }: Device, t: number): View {
  const camera = { azimuth: mix(front.azimuth, side.azimuth, t), elevation: mix(front.elevation, side.elevation, t) };
  const scale = mix(start.scale, finish.scale, t);
  const [ax, ay] = k.iso(anchor, start);
  const [bx, by] = k.iso(anchor, finish);
  const [cx, cy] = k.iso(anchor, { origin: [0, 0], scale, ...camera });
  return { origin: [mix(ax, bx, t) - cx, mix(ay, by, t) - cy], scale, ...camera };
}

export function draw(P: View) {
  const slab = (plan: Plan, z: number, h: number, className: string, steps = 3, bevel = 0) => solid(k.slabOf(plan, z, h, P, steps, bevel), className, bevel > 0);
  const quad = (points: Point3[], className: string) => `<path class="${className}" d="${k.pathOf(k.pointsAt(points, P), true)}"/>`;
  const flat = (point: Point3) => k.iso(point, P).map(round);
  const printed = (at: [number, number], z: number, text: string, size: number) => `<text class="printed" transform="${k.topMatrix(at, z, P, 'x')}" font-size="${size}">${text}</text>`;
  const route = (name: string, points: Point3[]) => {
    const [x, y] = flat(points[0]);
    const d = k.pathOf(k.pointsAt(points, P));
    return `<g class="route" data-bus="${name}">${line(d, 'trace')}${line(d, 'trace-lit')}<circle class="trace-pulse" r="3.4" cx="${x}" cy="${y}"/></g>`;
  };
  return { slab, quad, flat, printed, route };
}

export function chipPackage(P: View, plan: Plan, z: number, pins: number, keyAt: Point3, mark: number) {
  const { slab, flat, printed } = draw(P);
  const pitch = (plan.w - 4) / pins;
  const lead = Math.min(1.4, pitch * 0.55);
  const leads = Array.from({ length: pins }, (_, index) => plan.x + 2 + pitch * (index + 0.5) - lead / 2).flatMap((x) => [
    slab({ x, y: plan.y - plan.d * 0.18, w: lead, d: plan.d * 0.2, r: 0.2 }, z, 0.8, 'lead', 2),
    slab({ x, y: plan.y + plan.d - plan.d * 0.02, w: lead, d: plan.d * 0.2, r: 0.2 }, z, 0.8, 'lead', 2),
  ]);
  const [dx, dy] = flat([plan.x + plan.d * 0.2, plan.y + plan.d * 0.8, z + 3]);
  const hole = plan.d / 17;
  return [
    ...leads,
    slab(plan, z + 0.4, 2.6, 'tpm', 3, 0.4),
    `<circle class="pin-dot" cx="${dx}" cy="${dy}" r="${round(1.2 * hole)}"/>`,
    mark ? printed([plan.x + plan.d * 0.4, plan.y + plan.d * 0.85], z + 3, 'TPM 2.0', mark) : '',
    `<path class="keyhole" transform="${k.topMatrix([keyAt[0], keyAt[1]], keyAt[2], P, 'x')} scale(${round(hole)})" d="M-1.1 -5.6h2.2v4.2a2.3 2.3 0 1 1 -2.2 0Z"/>`,
  ].join('');
}

function bottom(P: View, { shell, tray, wall, inside }: Device, id: (name: string) => string) {
  const { slab, quad } = draw(P);
  const inner = k.insetPlan(shell, wall);
  const right = inner.x + inner.w;
  const [back, front] = [inner.y, inner.y + inner.d];
  const body = slab(shell, tray.bottom, tray.top - tray.bottom, 'case', 10, 0.6);
  return [
    `<path class="iso-halo board-halo" d="${k.haloOf(inner, tray.bottom - 4, 1, P)}"/>`,
    body,
    quad([[inner.x, back, tray.floor], [right, back, tray.floor], [right, front, tray.floor], [inner.x, front, tray.floor]], 'case-floor'),
    quad([[inner.x, back, tray.floor], [inner.x, back, tray.top], [right, back, tray.top], [right, back, tray.floor]], 'wall-back'),
    quad([[right, back, tray.floor], [right, back, tray.top], [right, front, tray.top], [right, front, tray.floor]], 'wall-side'),
    inside(P),
    `<g clip-path="url(#${id('rim')})">${body}</g>`,
  ].join('');
}

function key(P: View, { keyAt, keyScale }: Device, angle: number, lift: number, t: number, id: (name: string) => string) {
  const [x, y] = draw(P).flat(keyAt);
  const factor = round((keyScale * P.scale) / (1.2 * 1.58026));
  return `<g class="key-root" opacity="${round(clamp(t, 0.85, 1))}" transform="translate(${x} ${y}) scale(${factor})"><g class="key-plane" transform="${planeMatrix(P)}"><ellipse class="key-shadow" rx="12" ry="3.2" transform="rotate(90)" filter="url(#${id('blur')})"/><circle class="key-pulse" r="6"/></g><g class="key-lift" transform="translate(0 ${round(lift)})"><g class="key-geo">${keyMarkup(angle, P, id('metal'), lift)}</g></g></g>`;
}

function links(P: View, { shell, tray, slide, cable, guides }: Device, t: number) {
  const move = shifted(slide, t);
  const lines = guides ? [shell.y, shell.y + shell.d].map((y) => line(k.pathOf(k.pointsAt([[shell.x + shell.w, y, tray.top], move([shell.x, y, tray.top])], P)), 'guide')) : [];
  return `<g class="links" opacity="${round(clamp(t, 0.6, 1))}">${lines.join('')}</g>${draw(P).route('screen', cable(move))}`;
}

function hits(P: View, { callouts, surface }: Device) {
  return callouts.map(({ part, area }) => `<path class="hit" data-part="${part}" d="${k.planOutline(area, surface, P)}"/>`).join('');
}

function labels(P: View, { callouts, shell, tray, slide, height, stagger }: Device, t: number) {
  const { flat } = draw(P);
  const move = shifted(slide, t);
  const top = Math.min(...k.boxCorners(shell, tray.top, tray.top).map((point) => flat(move(point))[1])) - height * 0.04;
  const gap = height * 0.045;
  const points = callouts.map((callout) => ({ ...callout, point: flat(move(callout.at)) })).sort((a, b) => a.point[1] - b.point[1]);
  const callout = ({ text, part, point: [x, y] }: (typeof points)[number], index: number) => {
    const row = round(stagger ? top - (index % 2) * gap : top);
    return `<g class="callout" data-part="${part}"${t === 1 ? ' tabindex="0"' : ''}><path class="leader" d="M${x} ${round(row + 6)}V${y}"/><circle class="hotspot-ring" cx="${x}" cy="${y}" r="2.2"/><circle class="leader-end" cx="${x}" cy="${y}" r="2.2"/><text x="${x}" y="${row}" text-anchor="middle">${text}</text></g>`;
  };
  return `<g class="labels" opacity="${round(clamp(t, 0.85, 1))}">${points.map(callout).join('')}</g>`;
}

export function sceneOf(device: Device, t: number, angle: number, lift: number) {
  const P = cameraAt(device, t);
  const id = (name: string) => `${device.name}-${name}`;
  const [dx, dy] = k.axisVector(P, device.slide).map((value) => round(value * t));
  const rim = k.planOutline(k.insetPlan(device.shell, device.wall), device.tray.top, P);
  const clips = `<clipPath id="${id('rim')}" clipPathUnits="userSpaceOnUse"><path clip-rule="evenodd" d="M-9999 -9999H9999V9999H-9999Z${rim}"/></clipPath>`;
  return [
    clips,
    `<g transform="translate(${dx} ${dy})">${bottom(P, device, id)}${key(P, device, angle, lift, t, id)}${t === 1 ? hits(P, device) : ''}</g>`,
    links(P, device, t),
    device.cover(P),
    labels(P, device, t),
  ].join('');
}

export function svgOf(device: Device) {
  const id = (name: string) => `${device.name}-${name}`;
  const defs = `<defs><linearGradient id="${id('metal')}" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#d9dbcf"/><stop offset=".5" stop-color="#a9ab9e"/><stop offset="1" stop-color="#7c7e73"/></linearGradient><filter id="${id('blur')}" x="-1" y="-1" width="3" height="3"><feGaussianBlur stdDeviation="2.4"/></filter></defs>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" class="chip-art" data-device="${device.name}" viewBox="0 0 ${device.width} ${device.height}" aria-hidden="true" focusable="false">${defs}<g class="scene">${sceneOf(device, 0, 0, raised)}</g></svg>`;
}
