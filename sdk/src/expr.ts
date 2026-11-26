/**
 * The PML expression language in TypeScript: tokenizer, parser and printer.
 *
 * It mirrors `phantom_state/dsl` in the engine so editors can validate guards
 * and invariants as you type. `parseExpr(print(ast))` returns `ast` again,
 * which the property-based tests check with fast-check.
 */

export type Expr =
  | { kind: "int"; value: number }
  | { kind: "bool"; value: boolean }
  | { kind: "name"; id: string }
  | { kind: "index"; base: string; args: Expr[] }
  | { kind: "unary"; op: "not" | "-"; operand: Expr }
  | { kind: "binary"; op: BinaryOp; left: Expr; right: Expr }
  | { kind: "quant"; quant: "forall" | "exists" | "count"; variable: string; domain: string; body: Expr }
  | { kind: "setin"; element: Expr; items: Expr[] }
  | { kind: "ite"; cond: Expr; then: Expr; other: Expr };

export type BinaryOp = "and" | "or" | "=>" | "==" | "!=" | "<" | "<=" | ">" | ">=" | "+" | "-" | "*";

export const KEYWORDS = new Set([
  "and", "or", "not", "implies", "forall", "exists", "count", "in", "if", "then", "else", "true", "false",
]);

const OPERATORS = [":=", "==", "!=", "<=", ">=", "=>", "<", ">", "+", "-", "*", "(", ")", "[", "]", "{", "}", ",", ":", ";"];

export interface Token {
  kind: "INT" | "IDENT" | "KW" | "OP" | "EOF";
  value: string;
  line: number;
  col: number;
}

export class ExprSyntaxError extends Error {
  constructor(
    message: string,
    public readonly line: number,
    public readonly col: number,
  ) {
    super(`${message} (line ${line}, col ${col})`);
    this.name = "ExprSyntaxError";
  }
}

const MAX_DEPTH = 60;

export function tokenize(source: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  let line = 1;
  let col = 1;
  while (i < source.length) {
    const ch = source[i]!;
    if (ch === "\n") {
      i++;
      line++;
      col = 1;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") {
      i++;
      col++;
      continue;
    }
    if (ch === "#") {
      while (i < source.length && source[i] !== "\n") i++;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < source.length && /[0-9]/.test(source[i]!)) i++;
      out.push({ kind: "INT", value: source.slice(start, i), line, col });
      col += i - start;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < source.length && /[A-Za-z0-9_]/.test(source[i]!)) i++;
      const word = source.slice(start, i);
      out.push({ kind: KEYWORDS.has(word) ? "KW" : "IDENT", value: word, line, col });
      col += i - start;
      continue;
    }
    const op = OPERATORS.find((o) => source.startsWith(o, i));
    if (!op) throw new ExprSyntaxError(`unexpected character '${ch}'`, line, col);
    out.push({ kind: "OP", value: op, line, col });
    i += op.length;
    col += op.length;
  }
  out.push({ kind: "EOF", value: "", line, col });
  return out;
}

class Parser {
  private i = 0;
  private depth = 0;
  constructor(private readonly tokens: Token[]) {}

  peek(): Token {
    return this.tokens[this.i]!;
  }
  next(): Token {
    return this.tokens[this.i++]!;
  }
  isOp(...v: string[]): boolean {
    const t = this.peek();
    return t.kind === "OP" && v.includes(t.value);
  }
  isKw(...v: string[]): boolean {
    const t = this.peek();
    return t.kind === "KW" && v.includes(t.value);
  }
  fail(message: string, t = this.peek()): never {
    throw new ExprSyntaxError(message, t.line, t.col);
  }
  describe(t: Token): string {
    return t.kind === "EOF" ? "end of input" : `'${t.value}'`;
  }
  expectOp(v: string): Token {
    if (!this.isOp(v)) this.fail(`expected '${v}' but found ${this.describe(this.peek())}`);
    return this.next();
  }
  expectKw(v: string): Token {
    if (!this.isKw(v)) this.fail(`expected '${v}' but found ${this.describe(this.peek())}`);
    return this.next();
  }
  ident(what: string): string {
    const t = this.peek();
    if (t.kind !== "IDENT") this.fail(`expected ${what} but found ${this.describe(t)}`);
    return this.next().value;
  }
  enter(): void {
    if (++this.depth > MAX_DEPTH) this.fail("expression is nested too deeply");
  }

  expr(): Expr {
    this.enter();
    try {
      if (this.isKw("forall", "exists")) return this.quant();
      if (this.isKw("if")) return this.ite();
      return this.implies();
    } finally {
      this.depth--;
    }
  }
  quant(): Expr {
    const q = this.next().value as "forall" | "exists";
    const binds: [string, string][] = [];
    do {
      const v = this.ident("a variable name");
      this.expectKw("in");
      binds.push([v, this.ident("a domain name")]);
    } while (this.isOp(",") && this.next());
    this.expectOp(":");
    let body = this.expr();
    for (let k = binds.length - 1; k >= 0; k--) {
      body = { kind: "quant", quant: q, variable: binds[k]![0], domain: binds[k]![1], body };
    }
    return body;
  }
  ite(): Expr {
    this.expectKw("if");
    const cond = this.expr();
    this.expectKw("then");
    const then = this.expr();
    this.expectKw("else");
    return { kind: "ite", cond, then, other: this.expr() };
  }
  implies(): Expr {
    const left = this.or();
    if (this.isOp("=>") || this.isKw("implies")) {
      this.next();
      let right: Expr;
      if (this.isKw("forall", "exists")) right = this.quant();
      else if (this.isKw("if")) right = this.ite();
      else right = this.implies();
      return { kind: "binary", op: "=>", left, right };
    }
    return left;
  }
  or(): Expr {
    let left = this.and();
    while (this.isKw("or")) {
      this.next();
      left = { kind: "binary", op: "or", left, right: this.and() };
    }
    return left;
  }
  and(): Expr {
    let left = this.not();
    while (this.isKw("and")) {
      this.next();
      left = { kind: "binary", op: "and", left, right: this.not() };
    }
    return left;
  }
  not(): Expr {
    if (this.isKw("not")) {
      this.next();
      this.enter();
      try {
        return { kind: "unary", op: "not", operand: this.not() };
      } finally {
        this.depth--;
      }
    }
    return this.cmp();
  }
  cmp(): Expr {
    const left = this.sum();
    const cmpOps = ["==", "!=", "<", "<=", ">", ">="];
    if (this.isOp(...cmpOps)) {
      const op = this.next().value as BinaryOp;
      const right = this.sum();
      if (this.isOp(...cmpOps)) this.fail("comparisons cannot be chained; use 'and'");
      return { kind: "binary", op, left, right };
    }
    if (this.isKw("in")) {
      this.next();
      this.expectOp("{");
      const items = [this.expr()];
      while (this.isOp(",")) {
        this.next();
        items.push(this.expr());
      }
      this.expectOp("}");
      return { kind: "setin", element: left, items };
    }
    return left;
  }
  sum(): Expr {
    let left = this.term();
    while (this.isOp("+", "-")) {
      const op = this.next().value as BinaryOp;
      left = { kind: "binary", op, left, right: this.term() };
    }
    return left;
  }
  term(): Expr {
    let left = this.unary();
    while (this.isOp("*")) {
      this.next();
      left = { kind: "binary", op: "*", left, right: this.unary() };
    }
    return left;
  }
  unary(): Expr {
    if (this.isOp("-")) {
      this.next();
      this.enter();
      try {
        return { kind: "unary", op: "-", operand: this.unary() };
      } finally {
        this.depth--;
      }
    }
    return this.primary();
  }
  primary(): Expr {
    const t = this.peek();
    if (t.kind === "INT") {
      this.next();
      return { kind: "int", value: Number(t.value) };
    }
    if (t.kind === "KW" && (t.value === "true" || t.value === "false")) {
      this.next();
      return { kind: "bool", value: t.value === "true" };
    }
    if (t.kind === "KW" && (t.value === "forall" || t.value === "exists")) return this.quant();
    if (t.kind === "KW" && t.value === "if") return this.ite();
    if (t.kind === "KW" && t.value === "count") {
      this.next();
      this.expectOp("(");
      const variable = this.ident("a variable name");
      this.expectKw("in");
      const domain = this.ident("a domain name");
      this.expectOp(":");
      const body = this.expr();
      this.expectOp(")");
      return { kind: "quant", quant: "count", variable, domain, body };
    }
    if (t.kind === "IDENT") {
      this.next();
      const args: Expr[] = [];
      while (this.isOp("[")) {
        this.next();
        args.push(this.expr());
        while (this.isOp(",")) {
          this.next();
          args.push(this.expr());
        }
        this.expectOp("]");
      }
      return args.length ? { kind: "index", base: t.value, args } : { kind: "name", id: t.value };
    }
    if (t.kind === "OP" && t.value === "(") {
      this.next();
      const inner = this.expr();
      this.expectOp(")");
      return inner;
    }
    return this.fail(`unexpected ${this.describe(t)}`);
  }
}

/** Parse a guard or invariant. Throws {@link ExprSyntaxError}. */
export function parseExpr(source: string): Expr {
  if (!source.trim()) throw new ExprSyntaxError("empty expression", 1, 1);
  const p = new Parser(tokenize(source));
  const e = p.expr();
  if (p.peek().kind !== "EOF") p.fail(`unexpected ${p.describe(p.peek())} after the end of the expression`);
  return e;
}

/** Check an expression without throwing. */
export function checkExpr(source: string): { ok: true; expr: Expr } | { ok: false; error: ExprSyntaxError } {
  try {
    return { ok: true, expr: parseExpr(source) };
  } catch (e) {
    if (e instanceof ExprSyntaxError) return { ok: false, error: e };
    throw e;
  }
}

const PREC: Record<string, number> = {
  "=>": 1, or: 2, and: 3, not: 4, "==": 5, "!=": 5, "<": 5, "<=": 5, ">": 5, ">=": 5, in: 5, "+": 6, "-": 6, "*": 7, neg: 8,
};

function prec(e: Expr): number {
  switch (e.kind) {
    case "binary":
      return PREC[e.op]!;
    case "unary":
      return e.op === "not" ? PREC.not! : PREC.neg!;
    case "setin":
      return PREC.in!;
    case "quant":
      return e.quant === "count" ? 9 : 0;
    case "ite":
      return 0;
    default:
      return 9;
  }
}

function wrap(e: Expr, parent: number, strict: boolean): string {
  const text = print(e);
  const p = prec(e);
  return p < parent || (strict && p === parent) || p === 0 ? `(${text})` : text;
}

/** Print an expression back as PML with minimal parentheses. */
export function print(e: Expr): string {
  switch (e.kind) {
    case "int":
      return String(e.value);
    case "bool":
      return e.value ? "true" : "false";
    case "name":
      return e.id;
    case "index":
      return `${e.base}[${e.args.map(print).join(", ")}]`;
    case "unary":
      return e.op === "not" ? `not ${wrap(e.operand, prec(e), false)}` : `-${wrap(e.operand, prec(e), false)}`;
    case "binary": {
      const p = PREC[e.op]!;
      if (e.op === "=>") return `${wrap(e.left, p, true)} => ${wrap(e.right, p, false)}`;
      if (p === 5) return `${wrap(e.left, p, true)} ${e.op} ${wrap(e.right, p, true)}`;
      return `${wrap(e.left, p, false)} ${e.op} ${wrap(e.right, p, true)}`;
    }
    case "setin":
      return `${wrap(e.element, 5, true)} in {${e.items.map(print).join(", ")}}`;
    case "quant":
      return e.quant === "count"
        ? `count(${e.variable} in ${e.domain}: ${print(e.body)})`
        : `${e.quant} ${e.variable} in ${e.domain}: ${print(e.body)}`;
    case "ite":
      return `if ${print(e.cond)} then ${print(e.then)} else ${print(e.other)}`;
  }
}

/** Free identifiers (names and indexed bases) of an expression, minus bound variables. */
export function freeNames(e: Expr, bound: Set<string> = new Set()): Set<string> {
  const out = new Set<string>();
  const walk = (x: Expr, b: Set<string>): void => {
    switch (x.kind) {
      case "name":
        if (!b.has(x.id)) out.add(x.id);
        return;
      case "index":
        out.add(x.base);
        x.args.forEach((a) => walk(a, b));
        return;
      case "unary":
        return walk(x.operand, b);
      case "binary":
        walk(x.left, b);
        return walk(x.right, b);
      case "quant":
        return walk(x.body, new Set([...b, x.variable]));
      case "setin":
        walk(x.element, b);
        x.items.forEach((i) => walk(i, b));
        return;
      case "ite":
        walk(x.cond, b);
        walk(x.then, b);
        return walk(x.other, b);
      default:
        return;
    }
  };
  walk(e, bound);
  return out;
}
