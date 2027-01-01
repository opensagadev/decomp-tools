#!/usr/bin/env python3
"""What differs between the repositories that use these tools: their settings on GitHub, and the files they copied from
templates/, and LINKS. It only reports, and changes nothing.

    python3 report/repos.py             every repository
    python3 report/repos.py lsw2 lij1   these

It asks GitHub with `gh`, for the newest `main` of each, and compares with templates/ as it is here. SETTINGS and RULES are
what every repository has. A difference that is meant is in MEANT, with its reason.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

OWNER = "opensagadev"
TEMPLATES = Path(__file__).resolve().parents[1] / "templates"
GAMES = ("decomp-template-msvc", "lsw2", "bionicle", "lij1", "lij2", "saga-pc", "lb1")  # these have the files of templates/
REPOSITORIES = (*GAMES, "saga", "decomp-tools")

SETTINGS = {
    "default_branch": "main",
    "allow_squash_merge": True,
    "allow_merge_commit": False,
    "allow_rebase_merge": False,
    "delete_branch_on_merge": True,
    "has_issues": True,
    "has_wiki": False,
    "license": "GPL-3.0",
}
# at the top of a game, where other programs look for them
LINKS = {"Makefile": "tools/decomp-tools/annotated/Makefile", ".clang-format": "tools/decomp-tools/source/clang-format",
         ".clang-tidy": "tools/decomp-tools/source/clang-tidy"}
# of `main`: pull requests only, squashed, nobody rewrites or deletes it, and the last job of the CI has to pass
RULES = {"deletion": True, "non_fast_forward": True, "pull_request": ["squash"], "required_status_checks": ["build"]}

MEANT = {
    "decomp-template-msvc": {"required_status_checks": "it also tries `make init` with each compiler"},
    "lb1": {".clang-tidy": "clang can't read all of src/ yet (opensagadev/lb1#35)",
            ".github/workflows/matching-report.yml": "Alfred (tools/alfred.py) posts the report in his own comment",
            ".github/dependabot.yml": "the titles and labels that lb1's pull requests have",
            ".gitignore": "the folders of `make play` and of Nix"},
    "saga-pc": {".github/workflows/build.yml": "one more job, for the Debug exe"},
    "saga": {"required_status_checks": "another compiler and several platforms, built with Bazel"},
    "decomp-tools": {"required_status_checks": "`test`, its own tests"},
}


def ask(path):
    done = subprocess.run(["gh", "api", path], capture_output=True, text=True)
    if done.returncode:
        raise LookupError((done.stderr.strip() or done.stdout.strip()).splitlines()[0][:150])
    return json.loads(done.stdout)


def settings(repository):
    """{setting: value} as SETTINGS has them."""
    given = ask(f"repos/{OWNER}/{repository}")
    return {name: (given.get(name) or {}).get("spdx_id") if name == "license" else given.get(name) for name in SETTINGS}


def rules(repository):
    """{rule: value} as RULES has them, with every other rule of `main`."""
    out = {}
    for rule in ask(f"repos/{OWNER}/{repository}/rules/branches/main"):
        kind, parameters = rule["type"], rule.get("parameters") or {}
        if kind == "pull_request":
            out[kind] = parameters["allowed_merge_methods"]
        elif kind == "required_status_checks":
            out[kind] = sorted(check["context"] for check in parameters[kind])
        else:
            out[kind] = True
    return out


def blob(data):
    """Git's hash of a file, or of the path that a link has."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def templates(folder=TEMPLATES):
    """{path: (mode, hash)} of LINKS and of the files in templates/, as Git names them."""
    out = {path: ("120000", blob(target.encode())) for path, target in LINKS.items()}
    for path in folder.rglob("*"):
        if path.is_file():
            out[path.relative_to(folder).as_posix()] = "100755" if os.access(path, os.X_OK) else "100644", blob(path.read_bytes())
    return out


def files(repository):
    """{path: (mode, hash)} of `main`."""
    tree = ask(f"repos/{OWNER}/{repository}/git/trees/main?recursive=1")
    if tree["truncated"]:
        raise LookupError("GitHub did not list every file")
    return {entry["path"]: (entry["mode"], entry["sha"]) for entry in tree["tree"]}


def differences(expected, found, meant):
    """(the lines to print, the names out of `meant` that do not differ)."""
    lines, used = [], set()
    for name in sorted({*expected, *found}):
        wanted, here = expected.get(name), found.get(name)
        if wanted == here:
            continue
        used.add(name)
        what = f"{shown(here)} (the others: {shown(wanted)})" if not isinstance(wanted, tuple) else "missing" if here is None else "differs"
        lines.append(f"  {name}: {what}" + (f" (meant: {meant[name]})" if name in meant else ""))
    return lines, used


def shown(value):
    return {None: "not set", True: "on", False: "off"}.get(value, value) if not isinstance(value, list) else " + ".join(value)


def report(repository, expected_files):
    meant, lines, used = MEANT.get(repository, {}), [], set()
    parts = [(SETTINGS, settings), (RULES, rules)]
    if repository in GAMES:
        parts.append((expected_files, lambda name: {path: entry for path, entry in files(name).items() if path in expected_files}))
    for expected, read in parts:
        try:
            more, names = differences(expected, read(repository), meant)
        except LookupError as error:
            more, names = [f"  not read: {error}"], set(meant)
        lines += more
        used |= names
    return lines + [f"  {name}: no difference any more, take it out of MEANT" for name in meant if name not in used]


def main(argv):
    if any(name.startswith("-") for name in argv):
        sys.exit(__doc__)
    expected = templates()
    for repository in argv or REPOSITORIES:
        lines = report(repository, expected)
        print(f"{repository}: {'as the others' if not lines else ''}".rstrip())
        for line in lines:
            print(line)


if __name__ == "__main__":
    main(sys.argv[1:])
