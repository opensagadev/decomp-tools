"""Module headers that do not compile on their own.

A unit includes the module headers it uses, so each of them has to compile
alone. This tool compiles every module header (the
entries of Project.header_list) in a translation unit of its own,

    #include "HEADER"
    #include "HEADER"

once as C (-std=c89) and once as C++ (-std=c++98), with the flags of
Project.analysis_flags, parsed by libclang (as layoutcheck does). The second include checks `#pragma once`.
A header is standalone when both compile without an error. Every header is C
as well as C++.

The number of headers that are not standalone has a ceiling in
config/standalone-budget.json (budget).

Results are cached per header in the shared scan cache (unitcache), keyed by the compiler,
the flags and the content of every project file a header can reach through
quoted includes (read without evaluating conditions, so the set is a superset).

    python3 tools/decomp-tools/decomp.py standalone --check          # fail when more headers fail than the budget allows
    python3 tools/decomp-tools/decomp.py standalone --list           # the failing headers with their first error
    python3 tools/decomp-tools/decomp.py standalone --write-budget   # lower the budget to the current count
    python3 tools/decomp-tools/decomp.py standalone HEADER...        # compile these headers and print their errors
    python3 tools/decomp-tools/decomp.py standalone --vc8 HEADER...  # compile with VC8 instead, C and C++
"""
import argparse
import hashlib
import json
import multiprocessing
from pathlib import Path
import re
import tempfile
import time


from . import budget, project

GAME = project.current
ROOT = GAME.root
BUDGET = ROOT / "config/standalone-budget.json"
KEY = "non-standalone"
# Bump when the cached result or its key changes meaning.
FORMAT = 1
LANGUAGES = {"c": "src/standalone_check.c", "c++": "src/standalone_check.cpp"}  # the made-up unit that includes the header
INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"([^"]+)"', re.M)


def language_flags(language):
    return [*GAME.analysis_language(LANGUAGES[language]), *(["-fdelayed-template-parsing"] if language == "c++" else [])]


def module_headers(root=ROOT):
    """The module headers (the entries of Project.header_list), as paths relative to src/."""
    path = root / GAME.header_list
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()] if path.is_file() else []
    return sorted({line for line in lines if line and not line.startswith("#") and (root / "src" / line).is_file()})


def all_headers_source(root=ROOT):
    """A translation unit that includes every module header (the tools' view of all declarations)."""
    return "".join(f'#include "{header}"\n' for header in module_headers(root))


def compile_all(flags, language):
    """(ok, errors) of every module header included together, function bodies skipped."""
    from . import layoutcheck
    ci = layoutcheck.cindex()
    unit = str(ROOT / "src/all_headers_check.c")
    tu = ci.Index.create().parse(unit, args=[*flags, *language_flags(language)],
                                 unsaved_files=[(unit, all_headers_source())],
                                 options=ci.TranslationUnit.PARSE_SKIP_FUNCTION_BODIES)
    errors = [f"{relative(d.location.file)}:{d.location.line}: {d.spelling}" for d in tu.diagnostics
              if d.severity >= ci.Diagnostic.Error]
    return not errors, "\n".join(errors)


def resolve(name, includer, root=ROOT):
    """The project file a quoted include names, the way the build searches (includer's directory, then
    Project.include_folders), or None for an SDK header."""
    for directory in (includer.parent, *(root / folder for folder in GAME.include_folders)):
        path = directory / name
        if path.is_file():
            return path.resolve()
    return None


def closure(header, root=ROOT, cache=None):
    """Every project file `header` (a path) can reach through quoted includes, itself included."""
    cache = {} if cache is None else cache
    seen, todo = set(), [Path(header).resolve()]
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        if path not in cache:
            text = path.read_text(encoding="utf-8", errors="replace")
            cache[path] = [found for name in INCLUDE.findall(text) if (found := resolve(name, path, root))]
        todo.extend(cache[path])
    return seen


def file_digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def cache_key(common, header, files, root=ROOT):
    parts = [FORMAT, common, header] + sorted((str(Path(path).relative_to(root)) if Path(path).is_relative_to(root)
                                                else str(path), file_digest(path)) for path in files)
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def clang_version(ci):
    """libclang's version string; _CXString.from_result takes (result, function, arguments) in the bindings of
    libclang 18 and (result) in later ones."""
    version = ci.conf.lib.clang_getClangVersion
    version.restype = ci._CXString
    if hasattr(version, "errcheck"):
        del version.errcheck
    result = version()
    try:
        return ci._CXString.from_result(result)
    except TypeError:
        return ci._CXString.from_result(result, None, None)


class Clang:
    """libclang (the pip bindings layoutcheck uses) with the flags of Project.analysis_flags:
    clang -fsyntax-only, function bodies skipped."""

    def __init__(self):
        from . import layoutcheck
        self.flags = GAME.analysis_flags()
        ci = layoutcheck.cindex()
        from . import unitcache  # noqa: PLC0415
        # The worktree's own path is no input: worktrees share the cache.
        common = unitcache.portable([clang_version(ci), self.flags, *map(language_flags, LANGUAGES)])
        self.common = hashlib.sha256(common.encode()).hexdigest()

    def compile(self, header, language, error_limit=1):
        """(ok, diagnostics text) of a unit that includes `header` twice."""
        return compile_header(header, self.flags, language, error_limit)

    def check(self, header):
        return check_header(header, self.flags)


def compile_header(header, flags, language, error_limit=1):
    from . import layoutcheck
    ci = layoutcheck.cindex()
    unit = str(ROOT / LANGUAGES[language])
    source = f'#include "{header}"\n#include "{header}"\n'
    tu = ci.Index.create().parse(unit, args=[*flags, *language_flags(language), f"-ferror-limit={error_limit}"],
                                 unsaved_files=[(unit, source)],
                                 options=ci.TranslationUnit.PARSE_SKIP_FUNCTION_BODIES)
    errors = [f"{relative(d.location.file)}:{d.location.line}: {d.spelling}" for d in tu.diagnostics
              if d.severity >= ci.Diagnostic.Error]
    return not errors, "\n".join(errors)


def relative(file):
    if file is None:
        return "<command line>"
    try:
        return str(Path(file.name).resolve().relative_to(ROOT))
    except ValueError:
        return file.name


def check_header(header, flags):
    """(standalone, first error) of a header, C first, then C++."""
    for language in LANGUAGES:
        ok, errors = compile_header(header, flags, language)
        if not ok:
            return False, f"{language}: {errors.splitlines()[0]}"
    return True, ""


def _check_job(job):
    return check_header(*job)


def scan(headers, compiler, jobs=2, use_cache=True, root=ROOT, cache_dir=None):
    """{header: (standalone, first error)}; cached by the content of every file a header can reach."""
    from . import unitcache  # noqa: PLC0415
    cache = unitcache.UnitCache("standalone", FORMAT, compiler.common, root=root, directory=cache_dir,
                                clang=False) if use_cache else None
    includes, keys, inputs = {}, {}, {}
    for header in headers:
        files = closure(root / "src" / header, root, includes)
        keys[header] = cache_key(compiler.common, header, files, root)
        inputs[header] = [Path(path).relative_to(root.resolve()).as_posix() for path in files
                          if Path(path).is_relative_to(root.resolve())]

    def check(names):
        started = time.time_ns()
        if jobs > 1 and len(names) > 1:
            with multiprocessing.Pool(min(jobs, len(names))) as pool:
                results = pool.map(_check_job, [(header, compiler.flags) for header in names])
        else:
            results = [compiler.check(header) for header in names]
        for header, result in zip(names, results):
            yield header, list(result), inputs[header], started

    if cache is None:
        return {header: tuple(result) for header, result, _, _ in check(list(headers))}
    found = unitcache.run_cached(cache, keys, check)
    return {header: tuple(found[header]) for header in headers}


def vc8(headers):
    """Compile each header alone with the game's compiler, C and C++; returns the number that fail."""
    failed = 0
    with tempfile.TemporaryDirectory(dir=GAME.build, prefix="standalone-") as scratch:
        for header in headers:
            for suffix in (".c", ".cpp"):
                unit = Path(scratch) / ("standalone" + suffix)
                unit.write_text(f'#include "{header}"\n#include "{header}"\n')
                errors = GAME.compile_errors(unit)
                status = "FAILED" if errors else "ok"
                print(f"{header} ({suffix[1:]}): {status}")
                for line in errors[:5]:
                    print("    " + line)
                failed += status != "ok"
    return failed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("headers", nargs="*", help="headers relative to src/ to compile and show")
    parser.add_argument("--check", action="store_true", help="fail when more headers fail than the budget")
    parser.add_argument("--list", action="store_true", help="list the headers that do not compile alone")
    parser.add_argument("--write-budget", action="store_true", help="lower the budget to the current count")
    parser.add_argument("--vc8", action="store_true", help="compile the named headers with VC8 instead")
    parser.add_argument("--jobs", type=int, default=None, help="libclang processes (default 4, CLANG_JOBS)")
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--budget", type=Path, default=BUDGET)
    args = parser.parse_args(argv)
    args.jobs = project.jobs(args.jobs)
    if args.vc8:
        return 1 if vc8(args.headers or module_headers()) else 0
    if args.headers:
        compiler = Clang()
        for header in args.headers:
            for language in LANGUAGES:
                ok, errors = compiler.compile(header, language, error_limit=20)
                print(f"{header} ({language}): {'ok' if ok else 'FAILED'}")
                if not ok:
                    print(errors)
        return 0
    headers = module_headers()
    results = scan(headers, Clang(), args.jobs, not args.no_cache)
    failing = sorted(header for header, (ok, _) in results.items() if not ok)
    if args.list:
        for header in failing:
            print(f"{header}: {results[header][1]}")
    print(f"standalone: {len(headers) - len(failing)} of {len(headers)} module headers compile on their own")
    current = {KEY: len(failing)}
    if args.write_budget:
        old = budget.load(args.budget)
        budget.write(args.budget, budget.lowered(old, current))
        print(f"Wrote {args.budget.relative_to(ROOT) if args.budget.is_relative_to(ROOT) else args.budget}")
        return 0
    if args.check:
        return budget.check("standalone", current, budget.load(args.budget),
                            project.command("standalone", "--write-budget"))[0]
    return 0
