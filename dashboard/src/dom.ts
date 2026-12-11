/**
 * Tiny DOM helpers. Every piece of text goes through `textContent`, never
 * `innerHTML`, so model names, traces and error messages cannot inject markup.
 */

export type Child = Node | string | number | null | undefined | false | Child[];
type Attrs = Record<string, string | number | boolean | undefined | ((e: Event) => void)>;

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Attrs = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    if (typeof v === "function") el.addEventListener(k.replace(/^on/, ""), v);
    else if (k === "class") el.className = String(v);
    else if (v === true) el.setAttribute(k, "");
    else el.setAttribute(k, String(v));
  }
  append(el, children);
  return el;
}

export function append(el: Element, children: Child[]): void {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    if (Array.isArray(c)) append(el, c);
    else el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

export function clear(el: Element): void {
  while (el.firstChild) el.firstChild.remove();
}

export function fmt(v: unknown): string {
  if (typeof v === "boolean") return v ? "true" : "false";
  if (v === null || v === undefined) return "—";
  return String(v);
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

export function download(name: string, text: string, type = "text/plain"): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ------------------------------------------------------------------ icons
 * Line icons drawn on a 24×24 grid. The shapes are fixed strings defined here,
 * built with createElementNS, so no outside text ever reaches the SVG. */

const SVG_NS = "http://www.w3.org/2000/svg";
type Shape = [tag: "path" | "circle", attrs: Record<string, string | number>];

const ICONS = {
  spec: [
    ["path", { d: "M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" }],
    ["path", { d: "M14 3v5h5M9 13h6M9 17h4" }],
  ],
  scan: [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["circle", { cx: 12, cy: 12, r: 4.5 }],
    ["path", { d: "M12 12l6.4-6.4" }],
  ],
  ghost: [
    ["path", { d: "M5 20.5V11a7 7 0 0 1 14 0v9.5l-2.4-1.8-2.3 1.8-2.3-1.8-2.3 1.8-2.3-1.8z" }],
    ["circle", { cx: 9.6, cy: 11, r: 1 }],
    ["circle", { cx: 14.4, cy: 11, r: 1 }],
  ],
  graph: [
    ["circle", { cx: 5.5, cy: 12, r: 2.3 }],
    ["circle", { cx: 18.5, cy: 5.5, r: 2.3 }],
    ["circle", { cx: 18.5, cy: 18.5, r: 2.3 }],
    ["path", { d: "M7.6 11l8.7-4.4M7.6 13l8.7 4.4" }],
  ],
  clock: [
    ["circle", { cx: 12, cy: 12, r: 9 }],
    ["path", { d: "M12 7.5V12l3 2" }],
  ],
  alert: [
    ["path", { d: "M10.3 4.2L2.6 18a2 2 0 0 0 1.7 3h15.4a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0z" }],
    ["path", { d: "M12 9.5v4M12 17h.01" }],
  ],
  shield: [
    ["path", { d: "M12 3l7.5 3v5.5c0 4.6-3.1 8.2-7.5 9.5-4.4-1.3-7.5-4.9-7.5-9.5V6z" }],
    ["path", { d: "M8.8 12.2l2.2 2.2 4.4-4.6" }],
  ],
  play: [["path", { d: "M8 5.5v13l10.5-6.5z" }]],
  download: [["path", { d: "M12 4v11M7.5 10.5L12 15l4.5-4.5M5 20h14" }]],
  upload: [["path", { d: "M12 15V4M7.5 8.5L12 4l4.5 4.5M5 20h14" }]],
  plus: [["path", { d: "M12 5v14M5 12h14" }]],
  minus: [["path", { d: "M5 12h14" }]],
  fit: [["path", { d: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5" }]],
  reset: [["path", { d: "M4.5 12a7.5 7.5 0 1 0 2.2-5.3M4.5 4v4.5H9" }]],
  back: [["path", { d: "M19 12H5M11 18l-6-6 6-6" }]],
  refresh: [["path", { d: "M19.5 12a7.5 7.5 0 1 1-2.2-5.3M19.5 4v4.5H15" }]],
} satisfies Record<string, Shape[]>;

export type IconName = keyof typeof ICONS;

export function icon(name: IconName, size = 18): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, "svg");
  const attrs: Record<string, string> = {
    viewBox: "0 0 24 24",
    width: String(size),
    height: String(size),
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "1.7",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
    focusable: "false",
    class: "icon",
  };
  for (const [k, v] of Object.entries(attrs)) svg.setAttribute(k, v);
  for (const [tag, shapeAttrs] of ICONS[name] as Shape[]) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(shapeAttrs)) el.setAttribute(k, String(v));
    svg.append(el);
  }
  return svg;
}

/** A figure with its name: used for the counts at the top of each result. */
export function tile(label: string, value: Child, note?: Child, tone = ""): HTMLElement {
  return h(
    "div",
    { class: `tile ${tone}`.trim() },
    h("p", { class: "tile-label" }, label),
    h("p", { class: "tile-value" }, value),
    note ? h("p", { class: "tile-note" }, note) : null,
  );
}
