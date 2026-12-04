const round = (value: number) => Math.round(value * 100) / 100;
const secrets = ['GitHub', 'Fastmail', 'Figma', 'Discord', 'Tailscale', 'Cachix', 'NixOS'];
export const glass = { width: 284, height: 177.5 };

const label = (x: number, y: number, size: number, className: string, text: string) =>
  `<text class="${className}" x="${x}" y="${y}" font-size="${size}">${text}</text>`;
const logo = (x: number, y: number, size: number) =>
  `<g class="app-logo" transform="translate(${x} ${y}) scale(${round(size / 160)})"><path fill-rule="evenodd" d="M37 32H123A5 5 0 0 1 128 37V123A5 5 0 0 1 123 128H37A5 5 0 0 1 32 123V37A5 5 0 0 1 37 32ZM80 50C71.36 50 64.356 57.004 64.356 65.644C64.356 72.097 68.263 77.636 73.84 80.028L69.142 110H91.965L86.702 79.783C91.988 77.273 95.644 71.886 95.644 65.644C95.644 57.004 88.64 50 80 50Z"/>${[[56, 16, 16, 24], [88, 16, 16, 24], [56, 120, 16, 24], [88, 120, 16, 24], [16, 56, 24, 16], [16, 88, 24, 16], [120, 56, 24, 16], [120, 88, 24, 16]].map(([px, py, w, h]) => `<rect x="${px}" y="${py}" width="${w}" height="${h}" rx="2"/>`).join('')}</g>`;
const rect = (x: number, y: number, width: number, height: number, className: string, radius = 0) =>
  `<rect class="${className}" x="${x}" y="${y}" width="${width}" height="${height}"${radius ? ` rx="${radius}"` : ''}/>`;

export function app() {
  const { width, height } = glass;
  const rows = secrets.map((name, index) => {
    const y = 19 + index * 22;
    return [
      index === 0 ? rect(52, y, 72, 22, 'app-selected') : '',
      rect(56, y + 5.5, 11, 11, 'app-icon', 2.4),
      label(71, y + 10, 5.6, 'app-name', name),
      rect(71, y + 13, 24, 2, 'app-bar'),
      `<path class="app-rule" d="M52 ${y + 22}H124"/>`,
    ].join('');
  });
  const fields = [0, 1, 2].map((index) => {
    const y = 30 + index * 12;
    const value = index === 1 ? label(178, y + 8.2, 6, 'app-value', '••••••••••••') : rect(178, y + 5, index ? 44 : 36, 2.2, 'app-bar strong');
    return `${rect(133, y + 5, 22, 2.2, 'app-bar')}${value}<path class="app-rule" d="M130 ${y + 12}H278"/>`;
  });
  return [
    rect(0, 0, 52, height, 'app-side'),
    rect(52, 0, 72, height, 'app-list'),
    rect(124, 0, width - 124, height, 'app-detail'),
    logo(4, 4, 11),
    `<text class="app-brand" x="17" y="12" font-size="5.8">FactorSeal</text>`,
    rect(5, 19, 42, 7, 'app-field', 1.6),
    rect(5, 30, 42, 8, 'app-ink', 1.6),
    rect(9, 33, 24, 2, 'app-ink-bar'),
    ...[[46, 26], [54, 30], [62, 22], [146, 24], [153, 30], [160, 26], [167, 20]].map(([y, w]) => rect(7, y, w, 2, 'app-bar')),
    `<text class="app-brand" x="57" y="12" font-size="5.4">Personal secrets</text>`,
    rect(113, 6, 7, 7, 'app-ink', 1.5),
    ...rows,
    rect(130, 6, 15, 15, 'app-icon', 3),
    label(150, 15.5, 10, 'app-heading', secrets[0]),
    rect(150, 18.5, 14, 2, 'app-bar'),
    rect(252, 8, 22, 9, 'app-button', 2),
    ...fields,
    rect(133, 72, 26, 2.2, 'app-bar'),
    `<path class="app-rule" d="M52 0V${height}M124 0V${height}"/>`,
  ].join('');
}

export function locked() {
  const { width, height } = glass;
  return [
    rect(0, 0, width, height, 'app-locked'),
    logo(4, 4, 12),
    label(18, 12.6, 6.6, 'app-brand', 'FactorSeal'),
    rect(250, 5, 28, 9, 'app-button', 2),
    `<path class="app-rule" d="M5 19H279"/>`,
    rect(87, 42, 110, 100, 'app-card', 4),
    logo(132, 52, 20),
    `<text class="app-heading" x="142" y="84" font-size="8.4" text-anchor="middle">Vault is sealed</text>`,
    rect(95, 99, 94, 10, 'app-field strong', 2),
    label(99, 105.8, 4.8, 'app-placeholder', 'FactorSeal password'),
    label(99, 106.6, 6.4, 'app-typed', ''),
    `<circle class="app-eye" cx="185" cy="104" r="2.2"/>`,
    rect(95, 114, 94, 10, 'app-ink', 2),
    `<text class="app-on-ink" x="142" y="120.8" font-size="5.2" text-anchor="middle">Unseal</text>`,
    '<rect class="hotspot-frame" x="93" y="97" width="98" height="14" rx="3"/>',
    '<rect class="hit" data-part="password" tabindex="0" x="93" y="97" width="98" height="14" rx="2"/>',
  ].join('');
}

export const phoneGlass = { width: 64, height: 136 };

export function phoneLocked() {
  const { width, height } = phoneGlass;
  return [
    rect(0, 0, width, height, 'app-locked'),
    logo(25, 32, 14),
    `<text class="app-heading" x="32" y="57" font-size="5.6" text-anchor="middle">Vault is sealed</text>`,
    rect(8, 65, 48, 8, 'app-field strong', 1.5),
    label(11, 70.2, 3.4, 'app-placeholder', 'FactorSeal password'),
    label(11, 70.9, 4.6, 'app-typed', ''),
    rect(8, 77, 48, 8, 'app-ink', 1.5),
    `<text class="app-on-ink" x="32" y="82.3" font-size="3.6" text-anchor="middle">Unseal</text>`,
    '<rect class="hotspot-frame" x="6" y="63" width="52" height="12" rx="2.5"/>',
    '<rect class="hit" data-part="password" tabindex="0" x="6" y="63" width="52" height="12" rx="2"/>',
  ].join('');
}

export function phoneApp() {
  const { width, height } = phoneGlass;
  const rows = secrets.map((name, index) => {
    const y = 18 + index * 15;
    return [
      rect(4, y + 3.5, 8, 8, 'app-icon', 1.8),
      label(15, y + 7.4, 4.2, 'app-name', name),
      rect(15, y + 9.4, 18, 1.6, 'app-bar'),
      `<path class="app-rule" d="M0 ${y + 15}H${width}"/>`,
    ].join('');
  });
  return [
    rect(0, 0, width, height, 'app-detail'),
    label(4, 12.4, 5, 'app-brand', 'Personal secrets'),
    rect(52, 6, 8, 8, 'app-ink', 1.6),
    `<path class="app-rule" d="M0 18H${width}"/>`,
    ...rows,
  ].join('');
}
