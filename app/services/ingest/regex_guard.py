"""AST-based ReDoS guard for analyst/AI-supplied custom parser regexes."""
from __future__ import annotations

import re

try:
    import re._parser as _re_parser  # Python 3.11+
except ImportError:  # pragma: no cover
    import sre_parse as _re_parser  # type: ignore[no-redef]

MAX_REGEX_LEN = 400

# ----------------------------------------------------------------- AST ReDoS guard
def _has_wildcard(sub) -> bool:
    for op, av in sub:
        if op == _re_parser.ANY:
            return True
        if op == _re_parser.SUBPATTERN and _has_wildcard(av[3]):
            return True
    return False


def _branch_fixed_prefixes(branches) -> list[str | None]:
    """Return fixed literal prefix (length >= 1) of each alternation branch, or None."""
    out: list[str | None] = []
    for br in branches:
        chars = []
        for op, av in br:
            if op == _re_parser.LITERAL:
                chars.append(chr(av))
            else:
                break
        out.append("".join(chars) if chars else None)
    return out


def _prefixes_disjoint(prefixes: list[str | None]) -> bool:
    """True only when every branch begins with a non-empty literal and no branch is
    a prefix of another (e.g. 'a' vs 'aa' overlaps -> False; 'foo' vs 'bar' -> True)."""
    if any(not p for p in prefixes):
        return False
    ps = [p for p in prefixes if p is not None]
    for i, a in enumerate(ps):
        for j, b in enumerate(ps):
            if i != j and (a.startswith(b) or b.startswith(a)):
                return False
    return True


def _repeat_char_sample(sub) -> set[int] | None:
    """Return a sample of ASCII codepoints (0..127) matched by a single-atom repeat body,
    or None if the body is not a simple single-character atom."""
    if len(sub) != 1:
        return None
    op, av = sub[0]
    if op == _re_parser.SUBPATTERN:
        return _repeat_char_sample(av[3])
    if op == _re_parser.ANY:
        return set(range(128)) - {10}
    if op == _re_parser.LITERAL:
        return {av} if av < 128 else set()
    if op == _re_parser.NOT_LITERAL:
        return set(range(128)) - {av}
    if op == _re_parser.IN:
        neg = False
        chars: set[int] = set()
        for sop, sav in av:
            if sop == _re_parser.NEGATE:
                neg = True
            elif sop == _re_parser.LITERAL and sav < 128:
                chars.add(sav)
            elif sop == _re_parser.RANGE:
                chars.update(range(max(0, sav[0]), min(128, sav[1] + 1)))
            elif sop == _re_parser.CATEGORY:
                chars.update(_category_ascii(sav))
        return (set(range(128)) - chars) if neg else chars
    if op == _re_parser.CATEGORY:
        return _category_ascii(av)
    return None


def _category_ascii(cat) -> set[int]:
    if cat == _re_parser.CATEGORY_DIGIT:
        return {ord(c) for c in "0123456789"}
    if cat == _re_parser.CATEGORY_NOT_DIGIT:
        return set(range(128)) - {ord(c) for c in "0123456789"}
    if cat == _re_parser.CATEGORY_SPACE:
        return {9, 10, 11, 12, 13, 32}
    if cat == _re_parser.CATEGORY_NOT_SPACE:
        return set(range(128)) - {9, 10, 11, 12, 13, 32}
    if cat == _re_parser.CATEGORY_WORD:
        return {ord(c) for c in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"}
    if cat == _re_parser.CATEGORY_NOT_WORD:
        return set(range(128)) - {ord(c) for c in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"}
    return set(range(128))


def _unbounded_tail_charset(node) -> set[int] | None:
    """If `node` is an unbounded repeat (possibly wrapped in a capturing group), return its ASCII charset."""
    op, av = node
    if op == _re_parser.SUBPATTERN and len(av[3]) == 1:
        return _unbounded_tail_charset(av[3][0])
    if op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT):
        _min_r, max_r, sub = av
        if max_r == _re_parser.MAXREPEAT:
            return _repeat_char_sample(sub)
    return None


def check_regex_safe(pattern: str) -> re.Pattern:
    """Parse `pattern` via stdlib regex AST and reject ReDoS constructs; returns compiled regex."""
    if not pattern or not pattern.strip():
        raise ValueError("regex pattern is required")
    if len(pattern) > MAX_REGEX_LEN:
        raise ValueError(f"regex pattern exceeds {MAX_REGEX_LEN} characters")
    try:
        parsed = _re_parser.parse(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc

    state = {"unbounded_wildcards": 0}

    def walk(nodes, in_var_repeat: bool, in_any_repeat: bool) -> None:
        prev_unbounded_cs: set[int] | None = None
        for node in nodes:
            op, av = node
            cur_cs = _unbounded_tail_charset(node)
            if cur_cs is not None and prev_unbounded_cs is not None and (cur_cs & prev_unbounded_cs):
                raise ValueError("regex rejected by ReDoS guard (adjacent overlapping unbounded quantifiers)")
            prev_unbounded_cs = cur_cs
            if op in (_re_parser.GROUPREF, _re_parser.GROUPREF_EXISTS):
                raise ValueError("regex rejected by ReDoS guard (backreferences are forbidden)")
            if op in (_re_parser.ASSERT, _re_parser.ASSERT_NOT):
                if in_any_repeat:
                    raise ValueError("regex rejected by ReDoS guard (lookaround inside repetition)")
                walk(av[1], in_var_repeat, in_any_repeat)
            elif op == _re_parser.SUBPATTERN:
                walk(av[3], in_var_repeat, in_any_repeat)
            elif op == _re_parser.BRANCH:
                branches = av[1]
                if in_var_repeat and len(branches) > 1 and not _prefixes_disjoint(_branch_fixed_prefixes(branches)):
                    raise ValueError("regex rejected by ReDoS guard (overlapping alternation inside repetition)")
                for br in branches:
                    walk(br, in_var_repeat, in_any_repeat)
            elif op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT):
                min_r, max_r, sub = av
                is_unbounded = (max_r == _re_parser.MAXREPEAT)
                is_exact_small = (min_r == max_r and max_r <= 8)
                is_var = not is_exact_small
                # Allow small exact fixed counts (e.g. `(?:\.\d{1,3}){3}`) only when outer is exact <= 8
                # and inner is bounded <= 8. Any other nested repetition is rejected.
                if in_var_repeat and (is_var or max_r > 1):
                    raise ValueError("regex rejected by ReDoS guard (nested quantifier)")
                if in_any_repeat and (is_unbounded or max_r > 8):
                    raise ValueError("regex rejected by ReDoS guard (unbounded quantifier inside repetition)")
                if is_unbounded and _has_wildcard(sub):
                    state["unbounded_wildcards"] += 1
                    if state["unbounded_wildcards"] > 1:
                        raise ValueError("regex rejected by ReDoS guard (multiple unbounded wildcards '.*'/'.+')")
                walk(sub, in_var_repeat or is_var, True)

    walk(parsed, False, False)
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc
