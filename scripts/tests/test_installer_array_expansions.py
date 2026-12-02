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
    """{name: (start, end, body)} of the script's functions."""
    return {m.group(1): (m.start(), m.end(), m.group(0)) for m in FUNCTION.finditer(text)}


def bare_expansions(text):
    """(function, array, line) of every unguarded "${a[@]}"/"${a[*]}"."""
    spans = functions(text)
    out = []
    for m in EXPANSION.finditer(text):
        prefix, name, sub, rest = m.groups()
        if prefix or rest:
            continue
        lead = '${%s[%s]+"' % (name, sub)
        if text[max(0, m.start() - len(lead)):m.start()] == lead:
            continue  # the inner half of ${a[@]+"${a[@]}"}
        func = next((f for f, (a, b, _) in spans.items() if a <= m.start() < b), MAIN)
        out.append((func, name, text.count("\n", 0, m.start()) + 1))
    return out


def unguarded(text):
    """The expansions neither guarded nor allowed, and the allowed ones whose
    evidence is not in the code: [(function, array, line or why)]."""
    spans = functions(text)
    bad = []
    for func, name, line in bare_expansions(text):
        entry = ALLOWED.get((func, name))
        if entry is None:
            bad.append((func, name, line))
            continue
        _why, where, pattern = entry
        where = where or func
        body = text if where == MAIN else (spans.get(where) or (0, 0, ""))[2]
        if not re.search(pattern, body):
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
