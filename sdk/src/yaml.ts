/**
 * A small, safe YAML emitter for plain JSON-like values.
 *
 * Strings are emitted plain only when that cannot change their meaning;
 * anything else (numbers-as-text, `yes`/`no`/`on`/`off`, `null`, special
 * characters, ...) is written as a JSON string, which is valid YAML.
 * Multi-line strings use literal blocks so expressions stay readable.
 */

const RESERVED = /^(true|false|yes|no|on|off|y|n|null|~|)$/i;
const NUMERIC = /^[-+]?(\.?\d[\d_]*(\.\d*)?([eE][-+]?\d+)?|\.inf|\.nan|0x[0-9a-f]+|0o[0-7]+)$/i;
const PLAIN = /^[A-Za-z_][A-Za-z0-9_.\-/ ]*$/;

function scalar(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("cannot serialise a non-finite number");
    return String(value);
  }
  const s = String(value);
  if (PLAIN.test(s) && !RESERVED.test(s) && !NUMERIC.test(s) && !s.endsWith(" ") && !s.includes(" #")) return s;
  return JSON.stringify(s);
}

function key(k: string): string {
  return scalar(k);
}

function emit(value: unknown, indent: number, out: string[], prefix: string): void {
  const pad = "  ".repeat(indent);
  if (Array.isArray(value)) {
    if (value.length === 0) {
      out.push(`${prefix}[]`);
      return;
    }
    if (prefix) out.push(prefix.trimEnd());
    for (const item of value) {
      if (item !== null && typeof item === "object") {
        const lines: string[] = [];
        emit(item, indent + 1, lines, "");
        const first = lines.shift() ?? "";
        out.push(`${pad}- ${first.trimStart()}`);
        out.push(...lines);
      } else {
        out.push(`${pad}- ${scalar(item)}`);
      }
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).filter(([, v]) => v !== undefined);
    if (entries.length === 0) {
      out.push(`${prefix}{}`);
      return;
    }
    if (prefix) out.push(prefix.trimEnd());
    for (const [k, v] of entries) {
      const head = `${pad}${key(k)}:`;
      if (typeof v === "string" && v.includes("\n")) {
        out.push(`${head} |`);
        for (const line of v.replace(/\n$/, "").split("\n")) out.push(`${pad}  ${line}`);
      } else if (v !== null && typeof v === "object") {
        emit(v, indent + 1, out, `${head} `);
      } else {
        out.push(`${head} ${scalar(v)}`);
      }
    }
    return;
  }
  out.push(`${prefix}${scalar(value)}`);
}

/** Serialise ``value`` (objects, arrays, strings, numbers, booleans) as YAML. */
export function toYAML(value: unknown): string {
  const out: string[] = [];
  emit(value, 0, out, "");
  return out.join("\n") + "\n";
}
