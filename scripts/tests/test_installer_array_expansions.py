"""Empty-array expansions in the installers (bash 3.2, #12/#13).

macOS's /bin/bash 3.2 treats "${a[@]}" of an empty array as an unbound
variable under `set -u` (bash 4.4 and later expand it to nothing). Every
"${name[@]}" / "${name[*]}" in scripts/quickstart.sh and
scripts/install-release.sh must therefore be the ${name[@]+"${name[@]}"}
form, or be listed below: an array that is never empty where it is used
(initialised with a first word in the same function, or by a named
helper), or a use behind a length check. Each entry names its function and
array, says why in one line, and gives the code that shows it, which the
test finds: a new use of the same name in another function still fails,
and an entry whose evidence is gone fails too. Plain text checks: no bash
3.2 is needed, so Linux CI runs it.

Each use belongs to the innermost function around it, indented nested
functions included; the bodies of quoted heredocs (<<'PY', <<"EOF") are
not shell code and are left out, while unquoted heredocs expand and are
checked. Evidence at the script's top level counts for a top-level use only
when it comes earlier, and for a function's use wherever it is. In the guard
form the inner expansion must name the same array and subscript.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]
QUICKSTART = SCRIPTS / "quickstart.sh"
INSTALL_RELEASE = SCRIPTS / "install-release.sh"

# ${name[@]} / ${name[*]} with nothing after the subscript; ${#a[@]},
# ${!a[@]}, ${a[@]+...} and ${a[@]:-...} are not bare.
EXPANSION = re.compile(r"\$\{([!#]?)([A-Za-z_][A-Za-z0-9_]*)\[([@*])\]([^}]*)\}")
# A function, as the other installer tests find one (function_text).
FUNCTION = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\(\) \{\n.*?^\}\n", re.S | re.M)
# A function at any indentation: `name() {` ending at a `}` line with the
# same indentation, or a one-line `name() { ...; }`.
DEFINITION = re.compile(r"^([ \t]*)([A-Za-z_][A-Za-z0-9_]*)\(\) \{(\n| .*?; \}\n)", re.M)
# A quoted heredoc (<<'X', <<"X", <<-'X'): its body is data, not code.
QUOTED_HEREDOC = re.compile(
    r"<<-?[ \t]*(['\"])([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n(.*?)^[ \t]*\2\n", re.S | re.M)
# The rest of a guard form ${a[@]+"${a[@]}"} after the outer subscript.
GUARD_REST = re.compile(r'\+"\$\{([A-Za-z_][A-Za-z0-9_]*)\[([@*])\]')
MAIN = "<main>"


def init(name):
    """A non-empty initialisation: `name=(word`, `local args=(word` or
    `local -a name=(word`."""
    return r"\b%s=\([^)\s]" % re.escape(name)


def length(name):
    return re.escape('"${#%s[@]}"' % name) + r" -(gt 0|eq 0)"


# (function, array): (why, where the evidence is (a function, or MAIN for
# the script's top level), pattern found there).
ALLOWED = {
    ("ensure_backend_subnet", "ids"): (
        "used inside `if [ \"${#ids[@]}\" -gt 0 ]`", None, length("ids")),
    ("lc_identity", "args"): ("args=(identity ...) first", None, init("args")),
    ("lc_pin_project", "args"): ("args=(pin ...) first", None, init("args")),
    ("lc_secrets_check", "args"): ("args=(secrets-check ...) first", None, init("args")),
    ("lc_env_merge", "args"): ("args=(env-merge ...) first", None, init("args")),
    ("lc_status", "args"): ("local args=(status . ...)", None, init("args")),
    ("lc_step_restore_point", "args"): ("args=(rp-create ...) first", None, init("args")),
    ("lc_step_restore_point", "LC_QS_RP_ARGS"): (
        "lc_qs_rp_args, called just before, sets LC_QS_RP_ARGS=(--install-type source ...)",
        "lc_qs_rp_args", r"\bLC_QS_RP_ARGS=\(--install-type "),
    ("lc_step_rb_carry", "args"): ("args=(carry ...) first", None, init("args")),
    ("lc_step_rb_audit", "args"): ("args=(audit-append ...) first", None, init("args")),
    ("lc_list_snapshots", "args"): ("local args=(rp-list --dir .)", None, init("args")),
    ("lc_space_plan_upgrade", "args"): ("args=(space-plan ...) first", None, init("args")),
    ("lc_mv_resume_check", "args"): ("args=(ar-key-check ...) first", None, init("args")),
    ("lc_step_ar_write", "args"): ("args=(ar-write ...) first", None, init("args")),
    ("lc_step_im_volumes", "created"): (
        "an empty list returns earlier (`if [ \"${#created[@]}\" -eq 0 ]`)", None,
        length("created")),
    ("lc_step_im_stage", "args"): ("args=(env-import ...) first", None, init("args")),
    ("lc_mv_relate_late", "args"): ("args=(import-relate ...) first", None, init("args")),
    ("lc_step_im_carry", "args"): ("local args=(import-rules ...)", None, init("args")),
    ("lc_qs_head_gate", "files"): (
        "used inside `if [ \"${#files[@]}\" -gt 0 ] && ...`", None, length("files")),
    ("lc_qs_rb_images_apply", "LC_QS_RB_TODO"): (
        "used inside `if [ \"${#LC_QS_RB_TODO[@]}\" -gt 0 ]`", None, length("LC_QS_RB_TODO")),
    ("prepare_host_step", "check_args"): (
        "local -a check_args=(--scanners ...)", None, init("check_args")),
    ("prepare_host_step", "target_args"): (
        "local -a target_args=(--scanners ...)", None, init("target_args")),
    ("prepare_host_step", "plan_args"): (
        "its callers run after plan_args=(plan --scanners ...)", MAIN, init("plan_args")),
    (MAIN, "plan_args"): ("plan_args=(plan --scanners ...) first", MAIN, init("plan_args")),
    (MAIN, "ONNX_FILES"): (
        "the else of `if [ \"${#ONNX_FILES[@]}\" -eq 0 ]`", MAIN, length("ONNX_FILES")),
    (MAIN, "up_args"): ("up_args=(up -d --no-build ...) first", MAIN, init("up_args")),
}


def functions(text):
    """{name: (start, end, body)} of the script's column-0 functions."""
    return {m.group(1): (m.start(), m.end(), m.group(0)) for m in FUNCTION.finditer(text)}


def code(text):
    """The text with every quoted heredoc's body blanked, offsets and line
    numbers unchanged."""
    def blank(m):
        start = m.start(3) - m.start()
        body = re.sub(r"[^\n]", " ", m.group(3))
        return m.group(0)[:start] + body + m.group(0)[start + len(m.group(3)):]
    return QUOTED_HEREDOC.sub(blank, text)


def spans(text):
    """[(start, end, name)] of every function in code(text), nested ones
    included."""
    out = []
    for m in DEFINITION.finditer(text):
        indent, name = m.group(1), m.group(2)
        if m.group(3) != "\n":
            out.append((m.start(), m.end(), name))
            continue
        end = re.compile(r"^%s\}\n" % re.escape(indent), re.M).search(text, m.end())
        out.append((m.start(), end.end() if end else len(text), name))
    return out


def owner(function_spans, pos):
    """The innermost function holding pos, or MAIN."""
    best = None
    for a, b, name in function_spans:
        if a <= pos < b and (best is None or a > best[0]):
            best = (a, b, name)
    return best[2] if best else MAIN


def top_level(text, function_spans):
    """code(text) with every function blanked: the script's top level."""
    chars = list(text)
    for a, b, _ in function_spans:
        for i in range(a, b):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def scan(text):
    """(bare, guards) of the script: bare = (function, array, line, offset)
    of every unguarded "${a[@]}"/"${a[*]}"; guards = (function, array, line,
    why) of every guard form whose inner expansion is not the same array and
    subscript."""
    text = code(text)
    function_spans = spans(text)
    bare, guards = [], []
    for m in EXPANSION.finditer(text):
        prefix, name, sub, rest = m.groups()
        if prefix:
            continue
        func = owner(function_spans, m.start())
        line = text.count("\n", 0, m.start()) + 1
        if rest:
            if rest.startswith("+"):
                g = GUARD_REST.fullmatch(rest)
                if not g or (g.group(1), g.group(2)) != (name, sub):
                    guards.append((func, name, line, "guard names %r" % rest))
            continue
        bare.append((func, name, line, m.start()))
    return bare, guards


def bare_expansions(text):
    """(function, array, line) of every unguarded "${a[@]}"/"${a[*]}"."""
    return [(f, n, line) for f, n, line, _ in scan(text)[0]]


def unguarded(text):
    """The expansions neither guarded nor allowed, the guard forms naming
    another array, and the allowed ones whose evidence is not in the code:
    [(function, array, line or why)]."""
    bare, guards = scan(text)
    cleaned = code(text)
    function_spans = spans(cleaned)
    main_code = top_level(cleaned, function_spans)
    bodies = {}
    for a, b, name in function_spans:
        bodies.setdefault(name, []).append(cleaned[a:b])
    bad = [(f, n, why) for f, n, _line, why in guards]
    for func, name, line, offset in bare:
        entry = ALLOWED.get((func, name))
        if entry is None:
            bad.append((func, name, line))
            continue
        _why, where, pattern = entry
        where = where or func
        if where == MAIN:
            # A top-level use needs the evidence earlier; a function's use
            # may rely on top-level code that runs before its callers.
            found = re.search(pattern, main_code[:offset] if func == MAIN else main_code)
        else:
            found = any(re.search(pattern, body) for body in bodies.get(where, ()))
        if not found:
            bad.append((func, name, "evidence %r not found in %s" % (pattern, where)))
    return bad


@pytest.mark.parametrize("script", [QUICKSTART, INSTALL_RELEASE], ids=lambda p: p.name)
def test_every_array_expansion_is_guarded_or_never_empty(script):
    bad = unguarded(script.read_text())
    assert not bad, (
        "%s: expand a possibly empty array as ${a[@]+\"${a[@]}\"} (bash 3.2 under set -u), "
        "or list it in ALLOWED with why: %s" % (script.name, bad))


def test_every_allowed_entry_is_still_used():
    used = set()
    for script in (QUICKSTART, INSTALL_RELEASE):
        used.update((f, n) for f, n, _ in bare_expansions(script.read_text()))
    assert sorted(set(ALLOWED) - used) == [], "stale ALLOWED entries"


def test_the_check_catches_an_unguarded_expansion():
    """The use #13 missed: lc_verify_upgrade's args is empty when the journal
    names no restore point, so it must stay guarded; a function whose array
    starts empty or loses its first word is caught too."""
    for script in (QUICKSTART, INSTALL_RELEASE):
        text = script.read_text()
        guarded = '--bridge "$LC_BRIDGE_CONTAINER" ${args[@]+"${args[@]}"} </dev/null)'
        assert text.count(guarded) == 1, script.name
        bad = unguarded(text.replace(guarded, '--bridge "$LC_BRIDGE_CONTAINER" "${args[@]}" '
                                              "</dev/null)"))
        assert [(f, n) for f, n, _ in bad] == [("lc_verify_upgrade", "args")], bad
        body = functions(text)["lc_identity"][2]
        emptied = body.replace("args=(identity ", "args=()\n    args+=(identity ", 1)
        assert emptied != body
        bad = unguarded(text.replace(body, emptied))
        assert [(f, n) for f, n, _ in bad] == [("lc_identity", "args")], bad
        bad = unguarded(text + '\nnew_helper() {\n    lc_tool "${args[@]}"\n}\n')
        assert [(f, n) for f, n, _ in bad] == [("new_helper", "args")], bad


def test_a_mistyped_guard_name_is_caught():
    """The guard form's inner expansion must name the outer array: a typo
    there would expand an unset name, which nothing reported before."""
    for script in (QUICKSTART, INSTALL_RELEASE):
        text = script.read_text()
        guarded = '${args[@]+"${args[@]}"} </dev/null)'
        assert text.count(guarded) == 1, script.name
        bad = unguarded(text.replace(guarded, '${args[@]+"${argz[@]}"} </dev/null)'))
        assert [(f, n) for f, n, _ in bad] == [("lc_verify_upgrade", "args")], bad
        assert "guard names" in bad[0][2]
        bad = unguarded(text.replace(guarded, '${args[@]+"${args[*]}"} </dev/null)'))
        assert [(f, n) for f, n, _ in bad] == [("lc_verify_upgrade", "args")], bad


def test_nested_functions_and_heredocs_are_scoped():
    """An indented nested function owns its uses, even where a top-level
    entry exists for the same name; quoted heredoc bodies are not code,
    unquoted ones are."""
    nested = 'outer() {\n    f() {\n        x "${up_args[@]}"\n    }\n    f\n}\n'
    assert unguarded(nested) == [("f", "up_args", 3)]
    one_line = 'g() { x "${zz[@]}"; }\n'
    assert unguarded(one_line) == [("g", "zz", 1)]
    quoted = "h() {\n    python3 - <<'PY'\nprint(\"${zz[@]}\")\n}\nPY\n}\n"
    assert unguarded(quoted) == []
    dquoted = 'h() {\n    cat <<"EOF"\n"${zz[@]}"\nEOF\n}\n'
    assert unguarded(dquoted) == []
    unquoted = "h() {\n    cat <<EOF\n\"${zz[@]}\"\nEOF\n}\n"
    assert unguarded(unquoted) == [("h", "zz", 3)]
    # A '}' line inside a quoted heredoc no longer ends the function early.
    after = "h() {\n    python3 - <<'PY'\n}\nPY\n    x \"${zz[@]}\"\n}\n"
    assert unguarded(after) == [("h", "zz", 5)]


def test_top_level_evidence_must_come_before_a_top_level_use():
    """A top-level use needs its initialisation earlier in the top-level
    code; a function's use may rely on top-level code at any offset (its
    callers run after it), as prepare_host_step's plan_args does."""
    late = 'x "${up_args[@]}"\nup_args=(up -d)\n'
    bad = unguarded(late)
    assert [(f, n) for f, n, _ in bad] == [(MAIN, "up_args")], bad
    assert "evidence" in bad[0][2]
    assert unguarded('up_args=(up -d)\nx "${up_args[@]}"\n') == []
    caller_later = ('prepare_host_step() {\n    q "${plan_args[@]}"\n}\n'
                    "plan_args=(plan --scanners x)\nprepare_host_step\n")
    assert unguarded(caller_later) == []
    # Evidence only inside some function does not count as top level.
    hidden = 'other() {\n    up_args=(up -d)\n}\nx "${up_args[@]}"\n'
    assert [(f, n) for f, n, _ in unguarded(hidden)] == [(MAIN, "up_args")]
