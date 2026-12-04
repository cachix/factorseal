import { parts } from '../data/security';
import { laptop } from './vault-laptop';
import { phone } from './vault-phone';
import { cameraAt, raised, sceneOf } from './vault-scene';
import { keyMarkup, shadowAngle } from './vault-key';

const duration = 3.8;
const sealing = 1.5;
const typing = Array.from({ length: 8 }, (_, index) => 0.03 + index * 0.05);

const easeInOut = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - (-2 * t + 2) ** 3 / 2);
const easeOut = (t: number) => 1 - (1 - t) ** 4;
const linear = (t: number) => t;

function span(time: number, start: number, end: number, ease: (t: number) => number) {
  return ease(Math.min(1, Math.max(0, (time - start) / (end - start))));
}

function elements(art: SVGSVGElement) {
  const part = <T extends Element>(selector: string) => art.querySelector<T>(selector)!;
  return {
    geometry: part<SVGGElement>('.key-geo'),
    lift: part<SVGGElement>('.key-lift'),
    shadow: part<SVGEllipseElement>('.key-shadow'),
    pulse: part<SVGCircleElement>('.key-pulse'),
    opened: part<SVGGElement>('.app-open'),
    typed: part<SVGTextElement>('.app-typed'),
    placeholder: part<SVGTextElement>('.app-placeholder'),
    routes: [...art.querySelectorAll<SVGGElement>('.route')].map((route) => {
      const trace = route.querySelector<SVGPathElement>('.trace')!;
      return { bus: route.dataset.bus, trace, length: trace.getTotalLength(), lit: route.querySelector<SVGPathElement>('.trace-lit')!, pulse: route.querySelector<SVGCircleElement>('.trace-pulse')! };
    }),
    keys: [...art.querySelectorAll<SVGGElement>('.keypress')].sort((a, b) => Number(a.dataset.order) - Number(b.dataset.order)),
  };
}

export function mountAssembly(root: HTMLElement) {
  const toggle = root.querySelector<HTMLInputElement>('#vault-toggle')!;
  const narrow = matchMedia('(max-width: 44rem)');
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  const figure = root.querySelector<HTMLElement>('#vault-assembly')!;
  const pick = () => (narrow.matches ? phone : laptop);
  let shape = pick();
  let art = root.querySelector<SVGSVGElement>(`[data-device="${shape.name}"]`)!;
  let scene = art.querySelector<SVGGElement>('.scene')!;
  const card = root.querySelector<HTMLElement>('#part-card')!;
  const [cardTitle, cardText] = [card.querySelector('strong')!, card.querySelector('p')!];
  const partOf = (event: Event) => (event.target as Element).closest('[data-part]');

  function show(target: Element) {
    const part = target.getAttribute('data-part') as keyof typeof parts;
    const { title, text } = parts[part];
    activate(part);
    const label = art.querySelector(`.callout[data-part="${part}"] text`);
    const box = (label ?? target).getBoundingClientRect();
    const top = label ? Math.min(...[...art.querySelectorAll('.callout text')].map((text) => text.getBoundingClientRect().top)) : box.top;
    const bounds = figure.getBoundingClientRect();
    cardTitle.textContent = title;
    cardText.textContent = text;
    card.hidden = false;
    const half = card.offsetWidth / 2;
    card.style.left = `${Math.min(Math.max(box.left + box.width / 2 - bounds.left, half), bounds.width - half)}px`;
    card.style.top = `${top - bounds.top}px`;
  }

  function activate(part?: string) {
    figure.querySelectorAll('.is-active').forEach((element) => element.classList.remove('is-active'));
    if (part) figure.querySelectorAll(`[data-part="${part}"]`).forEach((element) => element.classList.add('is-active'));
  }

  function hide() {
    card.hidden = true;
    activate();
  }

  function point(event: Event) {
    const target = partOf(event);
    if (target) show(target);
    else hide();
  }

  function leave(event: PointerEvent) {
    if (event.pointerType !== 'touch') hide();
  }

  function press(event: Event) {
    if (partOf(event)) event.preventDefault();
  }

  let progress = toggle.checked ? 1 : 0;
  let hold = 1;
  let angle = 0;
  let lift = 0;
  let out = 0;
  let view = elements(art);
  let frame = 0;
  let previous = 0;
  let visible = true;

  function render(now: number) {
    const time = progress * duration;
    const slide = Math.min(span(time, 0.5, 1.6, easeInOut), span(hold, 0, 0.45, easeInOut));
    const drop = Math.min(span(time, 1.6, 2.0, easeInOut), span(hold, 0.45, 0.6, easeInOut));
    const turn = Math.min(span(time, 2.0, 2.3, easeInOut), span(hold, 0.55, 0.75, easeInOut));
    const click = span(time, 2.25, 2.85, easeOut);
    const float = still.matches ? 0 : Math.sin(now / 520) * 4 * (1 - drop);
    const nextAngle = Math.round(turn * 900) / 10;
    const nextLift = Math.round((raised * (1 - drop) + float) * 10) / 10;

    if (slide !== out) {
      out = slide;
      angle = nextAngle;
      lift = nextLift;
      scene.innerHTML = sceneOf(shape, out, angle, lift);
      view = elements(art);
      hide();
      view.shadow.setAttribute('transform', `rotate(${shadowAngle(angle)})`);
    } else if (nextAngle !== angle || nextLift !== lift) {
      angle = nextAngle;
      lift = nextLift;
      view.geometry.innerHTML = keyMarkup(angle, cameraAt(shape, out), `${shape.name}-metal`, lift);
      view.lift.setAttribute('transform', `translate(0 ${lift})`);
      view.shadow.setAttribute('transform', `rotate(${shadowAngle(angle)})`);
    }
    const { shadow, pulse, routes, opened, typed, placeholder, keys } = view;
    shadow.style.opacity = String(0.5 * (1 - drop) ** 2);
    pulse.setAttribute('r', String(6 + 16 * click));
    pulse.style.opacity = String(click > 0 && click < 1 ? 0.55 * (1 - click) : 0);
    const legs = { key: span(time, 2.4, 2.75, easeInOut), vault: span(time, 2.75, 3.15, easeInOut), screen: span(time, 3.15, 3.55, easeInOut) };
    for (const { bus, trace, length, lit, pulse: runner } of routes) {
      const travel = Math.min(legs[bus as keyof typeof legs], span(hold, 0.7, 0.85, easeInOut));
      const spot = trace.getPointAtLength(length * travel);
      runner.setAttribute('cx', String(spot.x));
      runner.setAttribute('cy', String(spot.y));
      runner.style.opacity = String(travel > 0 && travel < 1 ? 1 : 0);
      lit.style.strokeDasharray = `${length * travel} ${length}`;
    }
    opened.style.opacity = String(Math.min(span(time, 3.5, 3.75, easeOut), span(hold, 0.85, 1, linear)));
    const count = hold === 1 ? typing.filter((at) => time >= at).length : 0;
    if (typed.textContent!.length !== count) typed.textContent = '•'.repeat(count);
    placeholder.style.opacity = count ? '0' : '1';
    keys.forEach((key, index) => key.toggleAttribute('data-down', hold === 1 && Math.abs(time - typing[index]) < 0.025));
  }

  function tick(now: number) {
    const elapsed = previous ? (now - previous) / 1000 : 0;
    previous = now;
    const target = toggle.checked ? 1 : 0;
    if (still.matches) {
      progress = target;
      hold = 1;
    } else if (!target) {
      hold = Math.max(0, hold - elapsed / sealing);
      if (hold === 0) progress = 0;
    } else if (progress === 0 || hold === 1) {
      hold = 1;
      progress = Math.min(1, progress + elapsed / duration);
    } else {
      hold = Math.min(1, hold + elapsed / sealing);
    }
    render(now);
    const idle = target ? progress === 1 && hold === 1 : progress === 0 || still.matches;
    frame = visible && !idle ? requestAnimationFrame(tick) : 0;
    if (!frame) previous = 0;
  }

  function swap() {
    shape = pick();
    art = root.querySelector<SVGSVGElement>(`[data-device="${shape.name}"]`)!;
    scene = art.querySelector<SVGGElement>('.scene')!;
    out = -1;
    render(performance.now());
  }

  function wake() {
    if (!frame && visible) frame = requestAnimationFrame(tick);
  }

  const observer = new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    wake();
  });
  observer.observe(figure);
  toggle.addEventListener('change', wake);
  toggle.addEventListener('change', hide);
  figure.addEventListener('pointerover', point);
  figure.addEventListener('pointerleave', leave);
  figure.addEventListener('focusin', point);
  figure.addEventListener('focusout', hide);
  figure.addEventListener('click', press);
  still.addEventListener('change', wake);
  narrow.addEventListener('change', swap);
  render(performance.now());

  return () => {
    cancelAnimationFrame(frame);
    observer.disconnect();
    toggle.removeEventListener('change', wake);
    toggle.removeEventListener('change', hide);
    figure.removeEventListener('pointerover', point);
    figure.removeEventListener('pointerleave', leave);
    figure.removeEventListener('focusin', point);
    figure.removeEventListener('focusout', hide);
    figure.removeEventListener('click', press);
    still.removeEventListener('change', wake);
    narrow.removeEventListener('change', swap);
  };
}
