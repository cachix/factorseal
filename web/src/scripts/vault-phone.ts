import * as k from '../lib/anatomy/iso-kit';
import type { Plan, Point3 } from '../lib/anatomy/iso-kit';
import { centre, chipPackage, device, draw, line, round, type View } from './vault-scene';
import { phoneApp, phoneGlass, phoneLocked } from './vault-screen';

const shell: Plan = { x: -36, y: -76, w: 72, d: 152, r: 10 };
const tray = { top: 0, floor: -5, bottom: -7 };
const slide: Point3 = [0, 175, -24];
const board: Plan = { x: -32, y: -72, w: 64, d: 62, r: 3 };
const battery: Plan = { x: -30, y: -4, w: 60, d: 74, r: 3 };
const top = tray.floor + 1.2;
const soc: Plan = { x: -10, y: -64, w: 20, d: 20, r: 1.5 };
const storage: Plan = { x: -31.1, y: -38, w: 11, d: 14, r: 1 };
const chip: Plan = { x: 11.4, y: -52, w: 18, d: 8, r: 0.6 };
const power: Plan = { x: -6, y: -32, w: 11, d: 11, r: 0.8 };
const passives: [number, number][] = [[-16, -24], [-15, -19], [12, -28], [16, -28], [20, -28], [26, -21], [-28, -66], [-21, -69], [15, -67], [19, -67], [10, -15], [-26, -16]];
const keyAt: Point3 = [chip.x + 4, chip.y + chip.d / 2, top + 3];
const screen: Plan = { x: -phoneGlass.width / 2, y: -phoneGlass.height / 2, w: phoneGlass.width, d: phoneGlass.height, r: 6 };

function inside(P: View) {
  const { slab, route } = draw(P);
  return [
    slab(battery, tray.floor, 3.4, 'cell', 4, 0.6),
    slab(board, tray.floor, 1.2, 'pcb', 6, 0.4),
    line(k.planOutline(k.insetPlan(soc, -2), top, P), 'silk'),
    route('key', [[chip.x + 8, chip.y + chip.d + 1.6, top], [chip.x + 8, soc.y + soc.d + 4, top], [soc.x + soc.w - 4, soc.y + soc.d + 4, top], [soc.x + soc.w - 4, soc.y + soc.d, top]]),
    route('vault', [[storage.x + storage.w, storage.y + storage.d / 2, top], [-14, storage.y + storage.d / 2, top], [-14, soc.y + soc.d - 4, top], [soc.x, soc.y + soc.d - 4, top]]),
    slab(soc, top, 0.8, 'cpu-substrate', 4, 0.3),
    slab(k.insetPlan(soc, 3.5), top + 0.8, 1.4, 'cpu-lid', 4, 0.4),
    slab(storage, top, 1.4, 'package', 3, 0.3),
    slab(power, top, 1.2, 'package', 3, 0.3),
    slab({ x: -9, y: -14, w: 18, d: 4, r: 0.6 }, top, 1.6, 'header', 2, 0.3),
    ...passives.map(([x, y]) => slab({ x, y, w: 2.4, d: 1.4, r: 0.2 }, top, 0.8, 'lead', 2)),
    chipPackage(P, chip, top, 6, keyAt, 0),
  ].join('');
}

function cover(P: View) {
  const { slab, flat } = draw(P);
  const [x, y] = flat([0, shell.y + 4, 2.6]);
  return [
    slab(shell, 0, 2.6, 'phone-front', 10, 0.6),
    `<g class="app" transform="${k.topMatrix([screen.x, screen.y], 2.6, P, 'x')}">${phoneLocked()}<g class="app-open">${phoneApp()}</g></g>`,
    `<circle class="phone-camera" cx="${x}" cy="${y}" r="${round(P.scale * 1.2)}"/>`,
  ].join('');
}

export const phone = device({
  name: 'phone',
  width: 400,
  height: 520,
  front: { azimuth: 98, elevation: 56 },
  side: { azimuth: 96, elevation: 58 },
  slide,
  anchor: [0, 0, 0],
  outline: k.boxCorners(shell, 0, 2.6),
  shell,
  tray,
  wall: 3,
  keyAt,
  keyScale: 0.32,
  surface: top + 2.2,
  stagger: false,
  guides: false,
  pan: -16,
  focus: [...k.boxCorners(board, tray.floor, tray.top).map(([x, y, z]): Point3 => [x + slide[0], y + slide[1], z + slide[2]]), [shell.x, 36, 2.6], [shell.x + shell.w, 36, 2.6]],
  callouts: [
    { text: 'Storage', part: 'storage', at: centre(storage, top + 1.4), area: k.insetPlan(storage, -2) },
    { text: 'Processor', part: 'processor', at: centre(k.insetPlan(soc, 3.5), top + 2.2), area: k.insetPlan(soc, -2) },
    { text: 'Security chip', part: 'phoneChip', at: [chip.x + 11, chip.y + chip.d / 2, top + 3], area: k.insetPlan(chip, -3) },
  ],
  inside,
  cover,
  cable: (move) => [move([soc.x + 2, soc.y, top]), move([soc.x + 2, shell.y, tray.top]), [soc.x + 2, shell.y + shell.d - 8, 0]],
});
