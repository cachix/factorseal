import * as k from '../lib/anatomy/iso-kit';
import type { Plan, Point3 } from '../lib/anatomy/iso-kit';
import { centre, chipPackage, device, draw, line, round, solid, type View } from './vault-scene';
import { app, locked } from './vault-screen';

const tilt = (18 * Math.PI) / 180;
const lidHeight = 196;
const lidDepth = 6;
const shell: Plan = { x: -150, y: -100, w: 300, d: 200, r: 10 };
const tray = { top: 0, floor: -6.5, bottom: -9 };
const board: Plan = { x: -136, y: -86, w: 272, d: 100, r: 4 };
const battery: Plan = { x: -120, y: 24, w: 240, d: 62, r: 4 };
const top = tray.floor + 3;
const tpm: Plan = { x: 46, y: -12, w: 44, d: 17, r: 1 };
const cpu: Plan = { x: -18, y: -62, w: 38, d: 38, r: 2 };
const ssd: Plan = { x: -118, y: -36, w: 74, d: 22, r: 2 };
const keyAt: Point3 = [tpm.x + 34, tpm.y + tpm.d / 2, top + 3];

const up: Point3 = [0, -Math.sin(tilt), Math.cos(tilt)];
const normal: Point3 = [0, Math.cos(tilt), Math.sin(tilt)];
const onLid = (u: number, h: number, n = 0): Point3 => [u, shell.y - 2 + h * up[1] + n * normal[1], 3 + h * up[2] + n * normal[2]];
const glassAt = { left: -142, top: lidHeight - 8 };

const typing = [17, 30, 22, 35, 45, 38, 26, 19];
const keyPlans: Plan[] = [
  ...Array.from({ length: 14 }, (_, col) => ({ x: -130 + col * 18.6, y: -90, w: 16, d: 8, r: 1.5 })),
  ...Array.from({ length: 56 }, (_, index) => ({ x: -130 + (index % 14) * 18.6, y: -78 + Math.floor(index / 14) * 18.6, w: 16, d: 16, r: 2 })),
  ...[[0, 1], [1, 1], [2, 1], [3, 1], [4, 6], [10, 1], [11, 1], [12, 1], [13, 1]].map(([col, span]) => ({ x: -130 + col * 18.6, y: -78 + 4 * 18.6, w: span * 18.6 - 2.6, d: 16, r: 2 })),
];

function inside(P: View) {
  const { slab, route } = draw(P);
  const ram: Plan = { x: 34, y: -78, w: 90, d: 24, r: 1 };
  return [
    slab(battery, tray.floor, 0.5, 'battery', 3),
    ...[0, 1, 2].map((index) => slab({ x: battery.x + 4 + index * 78, y: battery.y + 4, w: 74, d: battery.d - 8, r: 3 }, tray.floor + 0.5, 4, 'cell', 4, 0.6)),
    slab(board, tray.floor, 3, 'pcb', 6, 0.6),
    line(k.planOutline(k.insetPlan(cpu, -4), top, P), 'silk'),
    line(k.planOutline(k.insetPlan(tpm, -6), top, P), 'silk'),
    route('key', [[tpm.x, tpm.y + 6, top], [cpu.x + cpu.w + 8, tpm.y + 6, top], [cpu.x + cpu.w + 8, cpu.y + cpu.d - 6, top], [cpu.x + cpu.w, cpu.y + cpu.d - 6, top]]),
    route('vault', [[ssd.x + ssd.w + 8, ssd.y + ssd.d / 2, top], [cpu.x - 10, ssd.y + ssd.d / 2, top], [cpu.x - 10, cpu.y + cpu.d - 8, top], [cpu.x, cpu.y + cpu.d - 8, top]]),
    slab({ x: ram.x - 4, y: ram.y + 2, w: 4, d: ram.d - 4, r: 0.5 }, top, 4, 'header', 2),
    slab(ram, top + 2.6, 1, 'ram-board', 3, 0.3),
    ...[0, 1, 2, 3].map((index) => slab({ x: ram.x + 4 + index * 21, y: ram.y + 4, w: 17, d: 13, r: 0.6 }, top + 3.6, 1.4, 'ram-chip', 2)),
    slab(cpu, top, 1.4, 'cpu-substrate', 4, 0.4),
    slab(k.insetPlan(cpu, 7), top + 1.4, 2.4, 'cpu-lid', 6, 0.8),
    slab({ x: ssd.x + ssd.w, y: ssd.y - 2, w: 8, d: ssd.d + 4, r: 1 }, top, 4, 'header', 2, 0.4),
    slab(ssd, top + 2.2, 1, 'm2', 4, 0.3),
    slab({ x: ssd.x + 26, y: ssd.y + 3, w: 20, d: 16, r: 0.6 }, top + 3.2, 1.4, 'package', 2),
    slab({ x: ssd.x + 50, y: ssd.y + 3, w: 20, d: 16, r: 0.6 }, top + 3.2, 1.4, 'package', 2),
    solid(k.cylinder(ssd.x + 4, ssd.y + ssd.d / 2, 2.6, top + 3.2, 1, P, 16), 'screw'),
    chipPackage(P, tpm, top, 12, keyAt, 4.2),
  ].join('');
}

function cover(P: View) {
  const { slab, quad } = draw(P);
  const [ox, oy] = k.iso(onLid(glassAt.left, glassAt.top), P);
  const [ax, ay] = k.axisVector(P, [1, 0, 0]);
  const [dx, dy] = k.axisVector(P, [0, -up[1], -up[2]]);
  const matrix = `matrix(${round(ax)} ${round(ay)} ${round(dx)} ${round(dy)} ${round(ox)} ${round(oy)})`;
  const keys = keyPlans
    .map((plan, index) => {
      const cap = slab(plan, 3.5, 1, 'keycap', 3, 0.3);
      const order = typing.indexOf(index);
      return { depth: k.depthOf(centre(plan, 4.5), P), svg: order < 0 ? cap : `<g class="keypress" data-order="${order}">${cap}</g>` };
    })
    .sort((a, b) => a.depth - b.depth);
  return [
    quad([onLid(-150, 0, -lidDepth), onLid(-150, lidHeight, -lidDepth), onLid(-150, lidHeight), onLid(-150, 0)], 'lid-side'),
    quad([onLid(-150, lidHeight, -lidDepth), onLid(150, lidHeight, -lidDepth), onLid(150, lidHeight), onLid(-150, lidHeight)], 'lid-top'),
    quad([onLid(-150, 0), onLid(-150, lidHeight), onLid(150, lidHeight), onLid(150, 0)], 'lid-front'),
    `<g class="app" transform="${matrix}">${locked()}<g class="app-open">${app()}</g></g>`,
    slab(shell, 0, 3.5, 'deck', 10, 0.6),
    ...keys.map((item) => item.svg),
    slab({ x: -56, y: 28, w: 112, d: 64, r: 5 }, 3.5, 0.2, 'touchpad', 6),
  ].join('');
}

export const laptop = device({
  name: 'laptop',
  width: 1100,
  height: 600,
  front: { azimuth: 102, elevation: 20 },
  side: { azimuth: 124, elevation: 34.007 },
  slide: [430, 30, -70],
  anchor: [0, 0, 60],
  outline: [...k.boxCorners(shell, 0, 5), ...[-150, 150].flatMap((u) => [onLid(u, lidHeight), onLid(u, lidHeight, -lidDepth), onLid(u, 0)])],
  shell,
  tray,
  wall: 6,
  keyAt,
  keyScale: 0.75,
  surface: top + 3,
  stagger: true,
  guides: true,
  callouts: [
    { text: 'Disk', part: 'disk', at: [ssd.x + 30, ssd.y + 2, top + 3.2], area: k.insetPlan(ssd, -3) },
    { text: 'Processor', part: 'processor', at: centre(k.insetPlan(cpu, 7), top + 3.8), area: k.insetPlan(cpu, -3) },
    { text: 'Security chip', part: 'chip', at: [tpm.x + 10, tpm.y + 4, top + 3], area: k.insetPlan(tpm, -5) },
  ],
  inside,
  cover,
  cable: (move) => [move([cpu.x + cpu.w / 2, cpu.y, top]), move([cpu.x + cpu.w / 2, -92, top]), move([-140, -92, top]), move([-150, -92, tray.top]), [140, -92, 0]],
});
