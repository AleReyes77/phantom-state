import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { type BinaryOp, type Expr, ExprSyntaxError, checkExpr, freeNames, parseExpr, print } from "../src/expr.js";

const name = fc.constantFrom("a", "b", "flag", "x", "y");

const expr: fc.Arbitrary<Expr> = fc.letrec<{ e: Expr }>((tie) => ({
  e: fc.oneof(
    { depthSize: "small", withCrossShrink: true },
    fc.integer({ min: 0, max: 20 }).map((value): Expr => ({ kind: "int", value })),
    fc.boolean().map((value): Expr => ({ kind: "bool", value })),
    name.map((id): Expr => ({ kind: "name", id })),
    fc
      .tuple(fc.constantFrom("and", "or", "=>", "==", "!=", "<", "<=", ">", ">=", "+", "-", "*"), tie("e"), tie("e"))
      .map(([op, left, right]): Expr => ({ kind: "binary", op: op as BinaryOp, left, right })),
    fc.tuple(fc.constantFrom("not", "-"), tie("e")).map(([op, operand]): Expr => ({ kind: "unary", op: op as "not" | "-", operand })),
    fc.tuple(name, fc.array(tie("e"), { minLength: 1, maxLength: 2 })).map(([base, args]): Expr => ({ kind: "index", base, args })),
    fc
      .tuple(fc.constantFrom("forall", "exists", "count"), name, tie("e"))
      .map(([quant, variable, body]): Expr => ({ kind: "quant", quant: quant as "forall" | "exists" | "count", variable, domain: "Dom", body })),
    fc.tuple(tie("e"), fc.array(tie("e"), { minLength: 1, maxLength: 3 })).map(([element, items]): Expr => ({ kind: "setin", element, items })),
    fc.tuple(tie("e"), tie("e"), tie("e")).map(([cond, then, other]): Expr => ({ kind: "ite", cond, then, other })),
  ),
})).e;

describe("expression parser", () => {
  it("respects precedence and associativity", () => {
    expect(parseExpr("a or b and not c")).toEqual({
      kind: "binary",
      op: "or",
      left: { kind: "name", id: "a" },
      right: { kind: "binary", op: "and", left: { kind: "name", id: "b" }, right: { kind: "unary", op: "not", operand: { kind: "name", id: "c" } } },
    });
    const imp = parseExpr("a => b => c");
    expect(imp.kind === "binary" && imp.right.kind === "binary" && imp.right.op).toBe("=>");
  });

  it("parses quantifiers with several bindings and set membership", () => {
    const e = parseExpr("forall u in User, r in Resource: knows[u, r] => intended_read[u, r]");
    expect(e.kind).toBe("quant");
    expect(print(e)).toBe("forall u in User: forall r in Resource: knows[u, r] => intended_read[u, r]");
    expect(print(parseExpr("status[p] in {pending,approved}"))).toBe("status[p] in {pending, approved}");
  });

  it("reports errors with positions", () => {
    const r = checkExpr("a and\n  b +");
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error.line).toBe(2);
    expect(() => parseExpr("a == b == c")).toThrow(/chained/);
    expect(() => parseExpr("(".repeat(200) + "a" + ")".repeat(200))).toThrow(ExprSyntaxError);
    expect(() => parseExpr("a $ b")).toThrow(/unexpected character/);
  });

  it("finds free names", () => {
    expect([...freeNames(parseExpr("forall u in U: f[u] and g and not u"))].sort()).toEqual(["f", "g"]);
  });

  it("round-trips print/parse for random expressions (property)", () => {
    fc.assert(
      fc.property(expr, (e) => {
        expect(parseExpr(print(e))).toEqual(e);
      }),
      { numRuns: 500 },
    );
  });

  it("printing is idempotent (property)", () => {
    fc.assert(
      fc.property(expr, (e) => {
        const once = print(e);
        expect(print(parseExpr(once))).toBe(once);
      }),
      { numRuns: 300 },
    );
  });
});
