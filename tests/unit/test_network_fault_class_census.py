"""Phase 4.2 recurrence guardrail for network-fault host capabilities.

The census parses shipped Python source and README text; it does not import
service internals. Broad-shape matches are pinned to reviewed benign cases,
and any new or moved match fails closed for triage.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "hyperv_mcp"
_EXPECTED_COUNTS = {
    "P1": 3, "P2": 0, "P3": 17, "P4": 3, "P5": 0,
    "P6": 0, "P7": 0, "P8": 0, "P9": 0, "P10": 0,
}


def _parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _tools(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    return {
        node.name: node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and any(
            isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
            and dec.func.attr == "tool" and isinstance(dec.func.value, ast.Name)
            and dec.func.value.id == "mcp"
            for dec in node.decorator_list
        )
    }


def _params(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    return {
        arg.arg for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
    } | ({node.args.vararg.arg} if node.args.vararg else set()) | (
        {node.args.kwarg.arg} if node.args.kwarg else set()
    )


def _literal_names(tree: ast.Module, name: str) -> set[str]:
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if not any(isinstance(target, ast.Name) and target.id == name for target in targets):
            continue
        value = node.value
        if isinstance(value, ast.Dict):
            return {key.value for key in value.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)}
        if isinstance(value, (ast.Tuple, ast.List, ast.Set)):
            return {item.value for item in value.elts if isinstance(item, ast.Constant) and isinstance(item.value, str)}
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "frozenset" and value.args:
            items = value.args[0]
            if isinstance(items, (ast.Tuple, ast.List, ast.Set)):
                return {item.value for item in items.elts if isinstance(item, ast.Constant) and isinstance(item.value, str)}
    return set()


def _body(node: ast.FunctionDef | ast.AsyncFunctionDef):
    stack = list(reversed(node.body))
    while stack:
        child = stack.pop()
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield child
        stack.extend(reversed(list(ast.iter_child_nodes(child))))


def _source(path: Path, line: int, symbol: str) -> dict[str, Any]:
    return {"file": path.relative_to(ROOT).as_posix(), "line": line, "symbol": symbol}


def _p1(server: ast.Module) -> list[dict[str, Any]]:
    scopes = _literal_names(server, "TOOL_SCOPES")
    return [
        _source(SRC / "server.py", node.lineno, name)
        for name, node in sorted(_tools(server).items())
        if "lease_id" in _params(node) and name not in scopes
    ]


def _p2(server: ast.Module, operations: ast.Module) -> list[dict[str, Any]]:
    tools = _tools(server)
    detachable = _literal_names(operations, "DETACHABLE_TOOLS")
    gates = _literal_names(server, "_OPERATIONS_DESTRUCTIVE_GATES")
    return [
        _source(SRC / "server.py", tools[name].lineno, name)
        for name in sorted(detachable & tools.keys())
        if "confirm" in _params(tools[name]) and name not in gates
    ]


def _p3() -> list[dict[str, Any]]:
    hits = []
    for path in sorted(SRC.glob("*.py")):
        tree = _parse(path)
        run_aliases: set[str] = set()
        module_aliases = {"pswindows"}
        policy_aliases = {"policy"}
        gate_aliases: set[str] = set()
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    if alias.name.endswith("pswindows"):
                        module_aliases.add(alias.asname or alias.name.rsplit(".", 1)[-1])
                    if alias.name.endswith("policy"):
                        policy_aliases.add(alias.asname or alias.name.rsplit(".", 1)[-1])
            if isinstance(stmt, ast.ImportFrom):
                if stmt.module and stmt.module.endswith("pswindows"):
                    run_aliases.update(alias.asname or alias.name for alias in stmt.names if alias.name == "run_ps")
                if stmt.module and stmt.module.endswith("policy"):
                    gate_aliases.update(alias.asname or alias.name for alias in stmt.names if alias.name in {"require_destructive", "require_category"})
        for function in (node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))):
            calls = []
            gated = False
            for node in _body(function):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if (isinstance(func, ast.Attribute) and func.attr == "run_ps" and isinstance(func.value, ast.Name) and func.value.id in module_aliases) or (isinstance(func, ast.Name) and func.id in run_aliases):
                    calls.append(node)
                if (isinstance(func, ast.Attribute) and func.attr in {"require_destructive", "require_category"} and isinstance(func.value, ast.Name) and func.value.id in policy_aliases) or (isinstance(func, ast.Name) and func.id in gate_aliases):
                    gated = True
            if calls and not gated:
                loc = _source(path, calls[0].lineno, function.name)
                loc["call_lines"] = sorted({call.lineno for call in calls})
                hits.append(loc)
    return hits


def _p4(store: ast.Module) -> list[dict[str, Any]]:
    hits = []
    cls = next((node for node in store.body if isinstance(node, ast.ClassDef) and node.name == "Store"), None)
    if cls is None:
        return hits
    for method in cls.body:
        if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) or not method.name.startswith(("op_", "profile_")):
            continue
        for node in _body(method):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or node.func.attr != "execute" or not node.args:
                continue
            sql = " ".join(part.value for part in ast.walk(node.args[0]) if isinstance(part, ast.Constant) and isinstance(part.value, str))
            table = re.search(r"\bUPDATE\s+(ops|network_fault_profiles)\b", sql, re.IGNORECASE)
            if table is None:
                continue
            state_column = "status" if table.group(1).lower() == "ops" else "state"
            set_part = re.split(r"\bWHERE\b", sql, maxsplit=1, flags=re.IGNORECASE)[0]
            where_parts = re.split(r"\bWHERE\b", sql, maxsplit=1, flags=re.IGNORECASE)
            if re.search(rf"\bSET\b[\s\S]*\b{state_column}\s*=", set_part, re.IGNORECASE):
                where = where_parts[1] if len(where_parts) > 1 else ""
                if not re.search(r"\bgeneration\s*=\s*\?", where, re.IGNORECASE):
                    hits.append(_source(SRC / "statestore.py", node.lineno, method.name))
    return hits


def _p5(agent: ast.Module) -> list[dict[str, Any]]:
    hits = []
    for node in ast.walk(agent):
        if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
            continue
        compare = node.test
        names = {part.id for part in ast.walk(compare) if isinstance(part, ast.Name)}
        if "CLEAN" not in names or not any(isinstance(op, (ast.Eq, ast.NotEq)) for op in compare.ops):
            continue
        unverified = any(
            isinstance(child, ast.Raise) and any(isinstance(n, ast.Name) and n.id == "CleanupRefusal" for n in ast.walk(child))
            for branch in (node.body, node.orelse) for stmt in branch for child in ast.walk(stmt)
        )
        if not unverified:
            hits.append(_source(SRC / "agent_isolation.py", compare.lineno, "reconcile_before_remove"))
    return hits


def _p6(operations: ast.Module) -> list[dict[str, Any]]:
    hits = []

    def visit(node: ast.AST, function: str, replay_branch: bool = False) -> None:
        if isinstance(node, ast.If):
            test = ast.unparse(node.test).lower()
            marked = replay_branch or any(word in test for word in ("replay", "existing", "send_state", "possibly_sent"))
            for child in (*node.body, *node.orelse):
                visit(child, function, marked)
            return
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "tool_fn" and replay_branch:
            hits.append(_source(SRC / "operations.py", node.lineno, function))
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                visit(child, function, replay_branch)

    for node in operations.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            visit(node, node.name)
    return hits


def _p7(media: ast.Module, lifecycle: ast.Module) -> list[dict[str, Any]]:
    hits = []
    for filename, tree in (("media.py", media), ("lifecycle.py", lifecycle)):
        for function in (node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))):
            body = list(_body(function))
            removed = [node for node in body if isinstance(node, ast.Constant) and isinstance(node.value, str) and re.search(r"\bRemove-VM\b", node.value, re.IGNORECASE)]
            reconciles = any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "reconcile_before_remove" for node in body)
            if removed and not reconciles:
                hits.append({"file": f"src/hyperv_mcp/{filename}", "line": removed[0].lineno, "symbol": function.name})
    return hits


def _p8(leases: ast.Module, readme: str) -> list[dict[str, Any]]:
    text = (SRC / "leases.py").read_text(encoding="utf-8")
    matrix = next((line for line in readme.splitlines() if "The conflict matrix is path-oriented." in line), "")
    pairs = []
    if "lifecycle lease blocks fault work" in matrix and "fault lease blocks lifecycle work" in matrix:
        pairs.append(("lifecycle", "network_fault"))
    if "lifecycle` remains exclusive against VM-keyed scopes" in matrix:
        pairs.extend(("lifecycle", scope) for scope in ("guest_exec", "transfer", "console"))
    scopes = _literal_names(leases, "SCOPES")
    has_acquire = "def acquire(" in text and "_blocking(live, mine)" in text
    has_call = "def begin_call_row(" in text and "_raise_call_conflict(_blocking(live, mine)" in text
    has_fault_check = 'if scope == "network_fault":' in text and "if scope == LIFECYCLE:" in text
    hits = []
    for left, right in pairs:
        if left not in scopes or right not in scopes:
            hits.append({"file": "src/hyperv_mcp/leases.py", "line": 43, "symbol": f"{left}<->{right}: missing scope"})
        elif not (has_acquire and has_call):
            hits.append({"file": "src/hyperv_mcp/leases.py", "line": 293, "symbol": f"{left}<->{right}: acquisition not enforced"})
        elif right == "network_fault" and not has_fault_check:
            hits.append({"file": "src/hyperv_mcp/leases.py", "line": 341, "symbol": f"{left}<->{right}: path exclusion missing"})
    return hits


def _p9(server: ast.Module) -> list[dict[str, Any]]:
    return [
        _source(SRC / "server.py", node.lineno, name)
        for name, node in sorted(_tools(server).items())
        if _params(node) & {"owner", "agent", "agent_id"}
    ]


def _p10(readme: str, registered: set[str]) -> list[dict[str, Any]]:
    hits = []
    lines = readme.splitlines()
    tool_token = re.compile(r"`(hyperv_[a-z0-9_]+)`")
    i = 0
    while i < len(lines):
        if not lines[i].lstrip().startswith("|"):
            i += 1
            continue
        start = i
        while i < len(lines) and lines[i].lstrip().startswith("|"):
            i += 1
        block = lines[start:i]
        if "tool" not in [cell.strip().lower() for cell in block[0].strip().strip("|").split("|")]:
            continue
        for offset, row in enumerate(block[2:], 2):
            for name in sorted(set(tool_token.findall(row)) - registered):
                hits.append({"file": "README.md", "line": start + offset + 1, "symbol": name})
    return hits


def _census() -> dict[str, list[dict[str, Any]]]:
    server = _parse(SRC / "server.py")
    operations = _parse(SRC / "operations.py")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    return {
        "P1": _p1(server), "P2": _p2(server, operations), "P3": _p3(),
        "P4": _p4(_parse(SRC / "statestore.py")),
        "P5": _p5(_parse(SRC / "agent_isolation.py")), "P6": _p6(operations),
        "P7": _p7(_parse(SRC / "media.py"), _parse(SRC / "lifecycle.py")),
        "P8": _p8(_parse(SRC / "leases.py"), readme), "P9": _p9(server),
        "P10": _p10(readme, set(_tools(server))),
    }


def test_census_counts_and_reviewed_broad_matches():
    """Run P1..P10 and pin all existing hits until re-disposed."""
    hits = _census()
    counts = {predicate: len(rows) for predicate, rows in hits.items()}
    assert counts == _EXPECTED_COUNTS, (
        "network-fault defect-class census changed; disposition every new or "
        f"removed match before updating the reviewed census: {counts}"
    )
    assert {row["symbol"] for row in hits["P1"]} == {
        "hyperv_console_click_target", "hyperv_lease_renew", "hyperv_lease_release",
    }
    assert {(row["file"], row["symbol"]) for row in hits["P3"]} == {
        ("src/hyperv_mcp/console.py", "_run"),
        ("src/hyperv_mcp/diagnostics.py", "_run"),
        ("src/hyperv_mcp/filetransfer.py", "_run"),
        ("src/hyperv_mcp/filetransfer.py", "_run_transfer"),
        ("src/hyperv_mcp/guestexec.py", "_run_inner"),
        ("src/hyperv_mcp/harvest.py", "_run"),
        ("src/hyperv_mcp/http_entry.py", "_handle_hvsocket_service"),
        ("src/hyperv_mcp/http_entry.py", "_handle_logon_task"),
        ("src/hyperv_mcp/lifecycle.py", "_run"),
        ("src/hyperv_mcp/media.py", "_run"),
        ("src/hyperv_mcp/readiness.py", "_run"),
        ("src/hyperv_mcp/relay.py", "_run_forward"),
        ("src/hyperv_mcp/server.py", "_powershell_provenance"),
        ("src/hyperv_mcp/server.py", "main"),
        ("src/hyperv_mcp/uia.py", "_run_uia_leg"),
        ("src/hyperv_mcp/uia.py", "_ps_guest_text"),
        ("src/hyperv_mcp/vmident.py", "_run"),
    }
    # The three P4 write sites remain the previously reviewed dispositions.
    # Pin by symbol so unrelated line movement does not change the verdict.
    assert {row["symbol"] for row in hits["P4"]} == {
        "profile_claim_path", "op_transition",
        "profile_quarantine_expired_reservation",
    }
    store_source = (SRC / "statestore.py").read_text(encoding="utf-8")
    claim_start = store_source.index("def profile_claim_path(")
    claim_end = store_source.index("def profile_update_intent(", claim_start)
    claim_body = store_source[claim_start:claim_end]
    assert "with self.transaction():" in claim_body and '"WHERE backend_id = ? AND path_key = ?"' in claim_body, (
        "profile_claim_path's non-generation state write must stay inside the "
        "serialized read/check/write transaction"
    )
    # profile_quarantine_expired_reservation (added by the PR #179 feedback fix for
    # persisting quarantine after an outer apply rollback) is a reviewed-benign P4
    # disposition: its expiry-window predicate is the concurrency token (any
    # legitimate transition defeats it -- re-claim writes a future reservation,
    # finalize/release reset mutation_expires_at to 0 -- and concurrent duplicate
    # writes are idempotent). Pin the guards through the AST so that text retained
    # in comments cannot satisfy the pin. The pin is whole-statement equality --
    # no SQL text parsing -- so no alternative SQL spelling can dodge it:
    #   - every execute-family call (an attribute call named execute, executemany
    #     or executescript) in the method must pass a literal SQL constant,
    #   - every such literal must equal the reviewed canonical quarantine
    #     statement below exactly, modulo collapsed whitespace runs; comments,
    #     disjunctions, negations, SQLite conflict clauses (UPDATE OR REPLACE),
    #     stacked statements, altered predicates or altered data values all
    #     change the statement and fail closed until a human reviews and updates
    #     this pin,
    #   - every such call must be collected through the body of a
    #     `with self.transaction():` whose context expression is exactly the
    #     zero-argument call on `self` (zero args, zero keywords), and must
    #     be reached as part of that body's own execution. Membership is
    #     collected per qualifying With by a whole-method walk: for each
    #     With whose context is exactly that call, every body statement is
    #     traversed by the prune rule below and its calls become
    #     transactional. THE PRUNE RULE IS SCOPED TO ONE BODY'S TRAVERSAL
    #     (round-17 R17) -- it is not a global whole-definition exclusion:
    #     a qualifying `with self.transaction():` nested inside any pruned
    #     construct (a nested class body, a method of one, a nested helper
    #     def) is found by the whole-method walk and supplies membership to
    #     its own body's calls. WHAT THIS PIN ENFORCES IS LEXICAL: every
    #     execute-family call in the method is a literal equal to the
    #     canonical statement and is collected through a qualifying
    #     with self.transaction(): body (or the nesting assert fires). It
    #     does NOT enforce a runtime transaction property: the execute
    #     family includes executescript, which implicitly COMMITs a pending
    #     transaction (documented at src/hyperv_mcp/statestore.py:109-111),
    #     so a future edit adding executescript BEFORE another write in a
    #     qualifying body would pass all three pins while splitting the
    #     writes into two transaction units (round-16 R18). The pinned
    #     production method contains exactly one execute-family call (a
    #     single execute with the canonical literal), so the limitation
    #     does not apply to it; a future edit adding a second write to
    #     this body must be reviewed against this note -- the ratchet does
    #     not catch an executescript-then-write split on its own.
    #     Within one traversed body: calls inside a nested function or
    #     lambda definition do NOT count as part of that body's own
    #     execution, because those bodies execute only when the definition
    #     is invoked, not as part of the body itself (round-11 R13: a
    #     helper defined inside the body and called afterwards would
    #     otherwise pass static membership while running outside the
    #     transaction). A nested class definition is excluded from the
    #     traversed body by a separate CONSERVATIVE rule, not by
    #     invocation-deferral (round-14 R16): a class suite runs EAGERLY
    #     when the class statement is evaluated -- unlike a function/lambda
    #     body -- while the methods defined inside it are deferred to
    #     instantiation/call; the walk cannot separate the eager suite
    #     portion from the deferred method bodies within one ClassDef node.
    #     A generator expression is likewise
    #     excluded AS A WHOLE, as a conservative fail-closed rule (round-12
    #     R14): its element expression is deferred to iteration -- a
    #     generator built inside the body and iterated afterwards would
    #     otherwise pass static membership while running outside the
    #     transaction -- but its OUTERMOST ITERABLE is evaluated eagerly at
    #     generator creation, so a call there (e.g. `(x for x in
    #     self._connect().execute(SQL))`) runs even before any iteration;
    #     the static walk cannot distinguish an eagerly-consumed generator
    #     from a deferred one, so the whole expression is excluded from the
    #     traversed body and fails closed until reviewed (round-13 R15: the
    #     exclusion is deliberate conservatism, NOT a claim that every call
    #     inside a genexp waits for iteration; a comprehension is an
    #     expression, so no `with` can hide inside one and no nested
    #     transaction can supply membership around it). Eager
    #     comprehensions (list/set/dict) and try/except and if branches DO
    #     run as part of the enclosing statement's execution when the
    #     statement executes, so their calls count; a decorator on a
    #     nested definition is excluded from the traversed body with the
    #     whole definition -- also conservative, since decorators execute
    #     at definition time (a decorator is an expression, so the same
    #     no-nested-with note applies).
    quarantine_fn = next(
        (node for node in ast.walk(ast.parse(store_source))
         if isinstance(node, ast.FunctionDef)
         and node.name == "profile_quarantine_expired_reservation"),
        None,
    )
    assert quarantine_fn is not None, (
        "profile_quarantine_expired_reservation must exist as a store method"
    )

    def _is_execute_family(node: ast.AST) -> bool:
        # Single source of truth for the family definition: the equality pin
        # and the nesting pin must agree on what counts as an execute-family
        # call, or a call could fall into one pin and not the other.
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("execute", "executemany", "executescript")
        )

    def _execute_family_calls(scope: ast.AST) -> list[ast.Call]:
        found = []
        for node in ast.walk(scope):
            if _is_execute_family(node):
                found.append(node)
        return found

    def _runs_as_part_of(stmt: ast.stmt) -> list[ast.Call]:
        """Execute-family calls that run as part of THIS STATEMENT's own
        execution. The pruning is scoped to one With body's traversal, not
        a global exclusion (round-17 R17): the collection walk finds every
        qualifying `with self.transaction():` in the whole method, so one
        nested inside a pruned construct supplies membership to its own
        body's calls. Pruned within a traversal: nested function/lambda
        bodies (their calls execute only when the definition is invoked --
        round-11 R13: a helper defined inside the With body and called
        afterwards must not count as transaction-nested even though it is
        statically contained in the body); nested class definitions,
        conservatively (round-14 R16) -- a class suite runs eagerly at the
        class statement, unlike a function/lambda body, while its methods
        are deferred, so the walk cannot separate the eager suite from the
        deferred method bodies and excludes the whole ClassDef from THIS
        traversal; and generator expressions, as a WHOLE, conservatively
        (round-12 R14): a genexp's element is deferred to iteration -- a
        generator built inside the body and iterated afterwards must not
        count as transaction-nested -- but its outermost iterable is
        evaluated eagerly at creation, so the walk cannot tell a deferred
        genexp from an eagerly-consumed one; excluding the whole expression
        fails closed until reviewed (round-13 R15: the pruning is deliberate
        conservatism, not a claim that every call inside a genexp waits for
        iteration). Eager comprehensions and try/except and if branches run
        with the enclosing statement and are NOT pruned."""
        found = []
        stack = [stmt]
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef, ast.Lambda, ast.GeneratorExp)):
                continue
            if _is_execute_family(node):
                found.append(node)
            stack.extend(ast.iter_child_nodes(node))
        return found

    def _literal_sql(call: ast.Call) -> str | None:
        if (
            call.args
            and isinstance(call.args[0], ast.Constant)
            and isinstance(call.args[0].value, str)
        ):
            return call.args[0].value
        return None

    # The reviewed canonical statement: the exact literal SQL of the quarantine
    # write as the parser folds the production adjacent string constants, with
    # whitespace runs collapsed to single spaces. Whitespace-only normalization
    # (no case folding): SQLite data values such as state 'unknown' are
    # case-sensitive, so any case change also fails closed until reviewed.
    canonical_statement = " ".join((
        "UPDATE network_fault_profiles SET quarantine = 1, state = 'unknown', "
        "effective_json = '{\"state\":\"unknown\"}', updated_at = ? "
        "WHERE backend_id = ? AND path_key = ? AND mutation_expires_at > 0 "
        "AND mutation_expires_at <= ?"
    ).split())

    calls = _execute_family_calls(quarantine_fn)
    assert calls, (
        "profile_quarantine_expired_reservation must execute the reviewed "
        "quarantine write"
    )
    for call in calls:
        literal = _literal_sql(call)
        assert literal is not None, (
            "profile_quarantine_expired_reservation must execute only literal SQL "
            "constants; a non-literal shape (variable/f-string) would bypass the "
            "statement and nesting pins, so it fails closed"
        )
        assert " ".join(literal.split()) == canonical_statement, (
            "every execute-family call in profile_quarantine_expired_reservation "
            "must be exactly the reviewed canonical quarantine statement "
            f"(whitespace-insensitive): {canonical_statement!r} -- comments, "
            "disjunctions, negations, SQLite conflict clauses, stacked "
            "statements, altered predicates or data values change the statement's "
            "semantics and fail closed until a reviewed pin update; got: "
            f"{literal!r}"
        )

    transactional_ids = set()
    for node in ast.walk(quarantine_fn):
        if not isinstance(node, ast.With):
            continue
        for item in node.items:
            ctx = item.context_expr
            if not (
                isinstance(ctx, ast.Call)
                and isinstance(ctx.func, ast.Attribute)
                and ctx.func.attr == "transaction"
                and isinstance(ctx.func.value, ast.Name)
                and ctx.func.value.id == "self"
                and not ctx.args
                and not ctx.keywords
            ):
                continue
            for stmt in node.body:
                transactional_ids.update(
                    id(call) for call in _runs_as_part_of(stmt)
                )
    assert all(id(call) in transactional_ids for call in calls), (
        "profile_quarantine_expired_reservation's non-generation state write must "
        "be lexically contained in the serialized transaction (every "
        "execute-family call must be collected through a qualifying with "
        "self.transaction(): body's own execution -- the pin enforces this "
        "static property; its runtime limits, including executescript's "
        "implicit COMMIT (src/hyperv_mcp/statestore.py:109-111), are "
        "documented at the pin comment). This call is not collected through "
        "any qualifying body -- either outside every such body, inside a nested "
        "function/lambda body (runs only when invoked), inside a nested class "
        "definition (excluded from the traversed body, conservatively: its "
        "suite runs eagerly but its methods are deferred -- see the pin "
        "comment; a qualifying with nested INSIDE the class would supply its "
        "own membership), or inside a generator expression (excluded from "
        "the traversed body, conservatively: its element is deferred to "
        "iteration but its outermost iterable runs eagerly at creation, so "
        "the static walk cannot tell a deferred genexp from an "
        "eagerly-consumed one -- see the pin comment above)"
    )


def test_mutators_have_scope_policy_and_owner_gates():
    """Acquisition, destructive preflight and trusted ownership remain wired."""
    hits = _census()
    assert hits["P2"] == [], f"detachable confirm tools without preflight gates: {hits['P2']}"
    assert hits["P8"] == [], f"README-exclusive scopes missing acquisition enforcement: {hits['P8']}"
    assert hits["P9"] == [], f"registered tools accept caller owner identity: {hits['P9']}"


def test_readme_tool_tables_name_only_registered_tools():
    """Tool tables must not claim capabilities for nonexistent registrations."""
    hits = _census()
    assert hits["P10"] == [], f"README tool matrix has unregistered names: {hits['P10']}"
