from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from phantom_state.dsl import ast, parse_expr, parse_statements, stmt_to_source, to_source
from phantom_state.errors import ExpressionSyntaxError


def test_precedence_and_associativity() -> None:
    e = parse_expr("a or b and not c")
    assert isinstance(e, ast.Binary) and e.op == "or"
    assert isinstance(e.right, ast.Binary) and e.right.op == "and"
    assert isinstance(e.right.right, ast.Unary)
    imp = parse_expr("a => b => c")
    assert imp == ast.Binary("=>", ast.Name("a"), ast.Binary("=>", ast.Name("b"), ast.Name("c")))
    arith = parse_expr("1 - 2 - 3 == x")
    assert arith.left == ast.Binary("-", ast.Binary("-", ast.IntLit(1), ast.IntLit(2)), ast.IntLit(3))


def test_quantifiers_indexing_and_sets() -> None:
    e = parse_expr("forall u in User, r in Res: knows[u, r] => ok[u][r]")
    assert isinstance(e, ast.Quant) and e.var == "u"
    assert isinstance(e.body, ast.Quant) and e.body.var == "r"
    assert e.body.body.right == ast.Index("ok", (ast.Name("u"), ast.Name("r")))
    s = parse_expr("status[p] in {draft, pending}")
    assert isinstance(s, ast.SetIn) and len(s.items) == 2
    c = parse_expr("count(x in D: f[x]) >= 2")
    assert isinstance(c.left, ast.Quant) and c.left.kind == "count"
    i = parse_expr("if a then 1 else 2")
    assert isinstance(i, ast.Ite)


def test_multiline_guard_and_comments() -> None:
    e = parse_expr("a and\n  # a comment\n  b")
    assert e == ast.Binary("and", ast.Name("a"), ast.Name("b"))


def test_statements() -> None:
    body = parse_statements("x := 1\nforall u in U { f[u] := true; g[u] := false }\nif x == 1 {\n  y := 2\n} else {\n  y := 3\n}")
    assert isinstance(body[0], ast.Assign)
    assert isinstance(body[1], ast.ForallStmt) and len(body[1].body) == 2
    assert isinstance(body[2], ast.IfStmt) and body[2].other


@pytest.mark.parametrize(
    ("source", "fragment"),
    [
        ("a and", "end of input"),
        ("a == b == c", "chained"),
        ("f[a", "expected ']'"),
        ("a $ b", "unexpected character"),
        ("", "empty"),
    ],
)
def test_syntax_errors(source: str, fragment: str) -> None:
    with pytest.raises(ExpressionSyntaxError) as info:
        parse_expr(source)
    assert fragment in str(info.value)


def test_error_position() -> None:
    with pytest.raises(ExpressionSyntaxError) as info:
        parse_expr("a and\n  b +")
    assert info.value.line == 2


def test_statement_errors() -> None:
    with pytest.raises(ExpressionSyntaxError):
        parse_statements("x := 1 y := 2")
    with pytest.raises(ExpressionSyntaxError):
        parse_statements("1 := x")


def test_deep_nesting_is_rejected() -> None:
    with pytest.raises(ExpressionSyntaxError):
        parse_expr("(" * 500 + "a" + ")" * 500)


# ----------------------------------------------------------------- property: print/parse round trip

names = st.sampled_from(["a", "b", "flag", "x", "y"])


def exprs() -> st.SearchStrategy[ast.Expr]:
    leaves = st.one_of(
        st.integers(0, 20).map(ast.IntLit),
        st.booleans().map(ast.BoolLit),
        names.map(ast.Name),
    )

    def extend(children: st.SearchStrategy[ast.Expr]) -> st.SearchStrategy[ast.Expr]:
        ops = ["and", "or", "=>", "==", "!=", "<", "<=", ">", ">=", "+", "-", "*"]
        return st.one_of(
            st.tuples(st.sampled_from(ops), children, children).map(lambda t: ast.Binary(t[0], t[1], t[2])),
            st.tuples(st.sampled_from(["not", "-"]), children).map(lambda t: ast.Unary(t[0], t[1])),
            st.tuples(names, st.lists(children, min_size=1, max_size=2)).map(lambda t: ast.Index(t[0], tuple(t[1]))),
            st.tuples(st.sampled_from(["forall", "exists", "count"]), names, children).map(
                lambda t: ast.Quant(t[0], t[1], "Dom", t[2])
            ),
            st.tuples(children, st.lists(children, min_size=1, max_size=3)).map(lambda t: ast.SetIn(t[0], tuple(t[1]))),
            st.tuples(children, children, children).map(lambda t: ast.Ite(*t)),
        )

    return st.recursive(leaves, extend, max_leaves=12)


@settings(max_examples=400, deadline=None)
@given(exprs())
def test_print_parse_round_trip(e: ast.Expr) -> None:
    text = to_source(e)
    assert parse_expr(text) == e, text


@settings(max_examples=100, deadline=None)
@given(exprs(), exprs())
def test_statement_round_trip(a: ast.Expr, b: ast.Expr) -> None:
    stmts = (
        ast.Assign(ast.Name("x"), a),
        ast.IfStmt(b, (ast.Assign(ast.Index("f", (ast.Name("u"),)), a),), (ast.Assign(ast.Name("y"), b),)),
        ast.ForallStmt("u", "U", (ast.Assign(ast.Index("f", (ast.Name("u"),)), b),)),
    )
    text = "\n".join(stmt_to_source(s) for s in stmts)
    assert parse_statements(text) == stmts, text
