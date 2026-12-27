"""Randomised source permuter for one function (decomp-permuter style), VC8 edition.

    permute NAME ... [--minutes 10]      these functions, one after the other
    permute --batch [N]                  the functions that are written but differ, the closest first

Candidates are random stacks of 1-3 mutations (mutate.py) of the function's current source. A few are compiled per cl run
in a reduced unit (reduced.py), in parallel worker processes, and ranked: exact, then the share of equal instructions, then
fewer diffclass hunks. An exact result or a new best counts only after a copy of the whole file gave it too; when no reduced
unit gives the whole file's code, every candidate goes there.

Search: improvements are always accepted, equal scores with probability `--neutral`, slightly worse ones rarely; after a
stretch without a new best it restarts from the best or the original. When everything around the current text was tried it
moves to another candidate as good as the best, and ends when there is none.

What it finds is minimised: groups of change hunks are reverted one at a time while the result stays as good. A result that
is only closer is kept when every mutation on its path keeps the meaning.

Results go to build/permute/: `NAME.patch`, and one JSON line per function in journal.jsonl. `--batch` skips the functions
in the journal. Nothing in the source is changed.

walk() is the search alone, for a game with its own way to measure a candidate (annotated/permute.py).
"""
import argparse
import collections
import copy
import difflib
import json
import multiprocessing
import os
from pathlib import Path
import random
import re
import shutil
import signal
import sys
import time
from typing import NamedTuple

from . import diffclass, mutate, project, reduced

WEIGHTS = ([1, 2, 3], [0.6, 0.3, 0.1])
BATCH = 4  # candidates per cl run
MISSES = 200  # repeats in a row that mean everything around the current text was tried
STALE = 300  # candidates without a new best before a restart


def key(r):
    return (r["exact"], r["score"], -r["hunks"])


class Subject:
    """One function as walk() measures it, in the terms of project.Game. `start:end` is its definition in `text`.

    full(code, work) compiles a copy of the whole file in the folder `work`, fast(unit, codes) a reduced unit. A result is
    {"exact", "score", "hunks"} or {"error"}."""

    def __init__(self, function, text, start, end):
        self.function, self.text, self.start, self.end = function, text, start, end

    def measure(self, obj):
        try:
            both = project.game.compare(self.function, obj)
        except LookupError as error:
            return {"error": str(error)}
        if both.exact:
            return {"exact": True, "score": 100.0, "hunks": 0}
        target, base = ([f"{i.mnemonic} {i.operands}" for i in side] for side in (both.target, both.base))
        score = 100 * difflib.SequenceMatcher(None, target, base, autojunk=False).ratio()
        return {"exact": False, "score": min(round(score, 2), 99.99),
                "hunks": diffclass.describe(both.target, both.base)["diff_hunks"]}

    def full(self, code, work):
        work.mkdir(parents=True, exist_ok=True)
        unit = self.function.unit
        source, obj = work / unit.name, work / "out.obj"
        source.write_text(self.text[:self.start] + code + self.text[self.end:], encoding="latin-1")
        obj.unlink(missing_ok=True)
        result = reduced.cl(unit, source, "/Fo" + project.game.windows(obj))
        if result.returncode or not obj.is_file():
            return {"error": "compile: " + "; ".join(l for l in result.stdout.splitlines() if " error " in l)[:500]}
        return self.measure(obj)

    def fast(self, unit, codes):
        return [self.measure(obj) if obj else {"error": "compile"} for obj in unit.objects(codes)]


# --- workers: one Scorer each, one function --------------------------------

_job = None


def _init(subject, unit, work):
    global _job
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # a worker that dies on Ctrl-C loses its task and join() waits for it
    _job = Scorer(subject, unit, work / str(os.getpid()))


def _score(codes, floor):
    return _job.batch(codes, floor)


class Scorer:
    """Scores texts of one function. fast() compiles the reduced unit when there is one;
    only full(), the whole file, may call anything exact."""

    def __init__(self, subject, unit, work):
        self.subject, self.unit, self.work = subject, copy.copy(unit), work
        if unit:
            self.unit.work = work / "unit"
            self.unit.work.mkdir(parents=True, exist_ok=True)

    def full(self, code):
        return self.subject.full(code, self.work)

    def fast(self, codes):
        return self.subject.fast(self.unit, codes) if self.unit else [self.full(c) for c in codes]

    def batch(self, codes, floor):
        """Results for `codes`; whatever is exact or ranks above `floor` is measured in the whole file."""
        return [self.full(code) if self.unit and "error" not in r and key(r) > floor else r
                for code, r in zip(codes, self.fast(codes))]


# --- minimiser --------------------------------------------------------------

def tokens(text):
    return re.findall(r"\s+|\w+|\S", text)


def lines(text):
    return text.splitlines(True)


def hunks_of(original, changed, split=tokens):
    """Change hunks (i1, i2, j1, j2) from original to changed, at token level (or `split`)."""
    head = 0
    limit = min(len(original), len(changed))
    while head < limit and original[head] == changed[head]:
        head += 1
    head = original.rfind("\n", 0, head) + 1
    tail = 0
    while tail < limit - head and original[-1 - tail] == changed[-1 - tail]:
        tail += 1
    cut = original.find("\n", len(original) - tail)
    tail = len(original) - cut - 1 if 0 <= cut < len(original) - 1 else 0
    tail = min(tail, len(original) - head, len(changed) - head)
    ends = lambda text: [text[:head]] if head else []
    a = ends(original) + split(original[head:len(original) - tail]) + ([original[len(original) - tail:]] if tail else [])
    b = ends(changed) + split(changed[head:len(changed) - tail]) + ([changed[len(changed) - tail:]] if tail else [])
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    return a, b, [op for op in matcher.get_opcodes() if op[0] != "equal"]


def rebuild(a, b, ops, keep):
    """Original tokens with only the hunks in `keep` taken from `changed`."""
    out, position = [], 0
    for index, (_, i1, i2, j1, j2) in enumerate(ops):
        out.extend(a[position:i1])
        out.extend(b[j1:j2] if index in keep else a[i1:i2])
        position = i2
    out.extend(a[position:])
    return "".join(out)


def hunk_groups(a, b, ops, original):
    """Hunks that only make sense together: a moved text (deleted here, inserted there) and
    hunks that share an identifier the original does not have (a new local's declaration,
    assignment and uses)."""
    known = set(re.findall(r"[A-Za-z_]\w*", original))
    parent = list(range(len(ops)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x, y):
        parent[find(x)] = find(y)

    inserted = ["".join(b[j1:j2]) for _, _, _, j1, j2 in ops]
    deleted = ["".join(a[i1:i2]) for _, i1, i2, _, _ in ops]
    owners = {}
    for k, text in enumerate(inserted):
        for name in set(re.findall(r"[A-Za-z_]\w*", text)) - known:
            owners.setdefault(name, []).append(k)
    for ks in owners.values():
        for k in ks[1:]:
            union(ks[0], k)
    for p, removed in enumerate(deleted):
        if re.search(r"[A-Za-z_]\w*", removed) and len(removed.strip()) >= 6:
            for q, added in enumerate(inserted):
                if q != p and added.strip() == removed.strip():
                    union(p, q)
    groups = {}
    for k in range(len(ops)):
        groups.setdefault(find(k), set()).add(k)
    return list(groups.values())


def _minimise_pass(score, original, found, good, split):
    a, b, ops = hunks_of(original, found, split)
    groups = hunk_groups(a, b, ops, original)
    keep = set(range(len(ops)))
    changed = True
    while changed:
        changed = False
        for group in sorted(groups, key=len, reverse=True):
            if not group <= keep:
                continue
            trial = keep - group
            value = score(rebuild(a, b, ops, trial))
            if value is not None and good(value):
                keep = trial
                changed = True
        if changed:
            continue
        # Hunks that only work together without sharing a new name: revert neighbouring groups pairwise.
        live = sorted((g for g in groups if g <= keep), key=min)
        for first, second in zip(live, live[1:]):
            if not (first | second) <= keep:
                continue
            trial = keep - first - second
            value = score(rebuild(a, b, ops, trial))
            if value is not None and good(value):
                keep = trial
                changed = True
    return rebuild(a, b, ops, keep)


def minimise(score, original, found, good):
    """Revert groups of change hunks while `good(result)` holds: whole changed lines first,
    then single tokens. `score(code)` is a result or None."""
    current = _minimise_pass(score, original, found, good, lines)
    return _minimise_pass(score, original, current, good, tokens)


# --- search ----------------------------------------------------------------

class Found(NamedTuple):
    code: object        # the function's new text, minimised; None when nothing is better than the start
    result: dict        # its result, or the start's
    exact: bool
    path: list          # the mutations (mutate.Site) that led there
    gains: dict         # {mutation kind: new bests it took part in}
    tried: int
    duplicates: int
    rate: float         # candidates per second


def fitted(src, text, start, end, tu, work, symbol, obj, log):
    """The reduced unit that gives the code `obj`, the whole file's object, has for `text`; None when there is none."""
    try:
        unit = reduced.Unit(src, text, start, end, tu, work)
        unit.fit(text[start:end], symbol, reduced.read_function(obj, symbol))
        log(f"reduced unit: {unit.kept} of {len(unit.defs)} functions")
        return unit
    except LookupError as e:
        log(f"compiling the full file: {e}")
        return None


def walk(subject, unit, parser, tu, src, function, base, start, end, init, work, finish, minutes=10.0, seed=0, workers=None,
         neutral=0.15, unnatural=False, log=lambda m: None):
    """Search from the function `base[start:end]` of the file `src`, whose result is `init`; return finish(Found).

    `parser` is the mutate.Parser of the file and `tu` its parse of `base`; `function` is the name libclang gives it.
    `finish` gets the result as soon as it is known, before the workers are shut down."""
    began, workers = time.time(), workers or max(1, (os.cpu_count() or 3) - 2)
    rng = random.Random(seed)
    prefix, first, suffix = base[:start], base[start:end], base[end:]
    before, after = reduced.hollow(tu, src, base, start, end)
    best_code, best, best_path = first, init, []
    cur_text, cur, cur_path = base, init, []
    seen, gains = {first}, collections.Counter()
    sites_text, sites, location = None, [], None
    deadline = time.time() + minutes * 60
    tried = duplicates = stale = failed = 0
    exact_code = None
    pool = multiprocessing.get_context("fork").Pool(workers, _init, (subject, unit, work))
    flying = []
    level = []  # (code, path) of untried starting points as good as the best
    spent = None  # the text whose neighbours are used up
    try:
        while time.time() < deadline and exact_code is None:
            batch, misses = [], 0
            while len(flying) < 2 * workers and cur_text != spent and misses < MISSES:
                if sites_text != cur_text:
                    try:
                        func = mutate.Function(parser.parse(before + cur_text[start:len(cur_text) - len(suffix)] + after),
                                               cur_text, src, function, location,
                                               offset=reduced.body(cur_text, start)[0])
                        location = func.location
                        sites = [s for s in mutate.sites(func, unnatural=unnatural)
                                 if unnatural or s.kind not in mutate.EXCEPTION_KINDS]
                        sites_text = cur_text
                    except (ValueError, StopIteration, LookupError) as e:
                        log(f"parse failed: {e}")
                        failed += 1
                        if best_code == first or failed > 20:
                            raise ValueError(f"mutation engine cannot parse the function: {e}")
                        cur_text, cur, cur_path = prefix + best_code + suffix, best, best_path
                        sites_text = None
                        location = None
                        continue
                if not sites:
                    break
                misses += 1
                chosen = mutate.combine(rng, sites, rng.choices(*WEIGHTS)[0])
                try:
                    text = mutate.apply(cur_text, chosen)
                except ValueError:
                    continue
                if not (text.startswith(prefix) and text.endswith(suffix)):
                    continue
                code = text[len(prefix):len(text) - len(suffix)]
                if code in seen:
                    duplicates += 1
                    continue
                seen.add(code)
                misses = 0
                batch.append((text, code, cur_path + chosen))
                if len(batch) == (BATCH if unit else 1):
                    flying.append((pool.apply_async(_score, ([c for _, c, _ in batch], key(best))), batch))
                    batch = []
            if misses == MISSES:
                spent = cur_text
            if batch:
                flying.append((pool.apply_async(_score, ([c for _, c, _ in batch], key(best))), batch))
            if not flying:
                if not level or duplicates > 2000 and duplicates > 5 * tried:
                    break
                code, cur_path = level.pop(rng.randrange(len(level)))
                cur_text, cur = prefix + code + suffix, best
                continue
            done = [f for f in flying if f[0].ready()]
            if not done:
                time.sleep(0.01)
                continue
            for item in done:
                flying.remove(item)
            for result, (text, code, path) in ((r, c) for f in done for r, c in zip(f[0].get(), f[1])):
                tried += 1
                if "error" in result:
                    continue
                if result["exact"]:
                    exact_code, best_code, best, best_path = code, code, result, path
                    log(f"{tried:6} EXACT via {', '.join(s.kind for s in path)}")
                    gains.update({s.kind for s in path[len(cur_path):] or path[-1:]})
                    break
                if key(result) > key(cur):
                    kinds = {s.kind for s in path[len(cur_path):] or path[-1:]}
                    cur_text, cur, cur_path = text, result, path
                    if key(result) > key(best):
                        best_code, best, best_path = code, result, path
                        stale = 0
                        level = []
                        gains.update(kinds)
                        log(f"{tried:6} best {result['score']}% hunks {result['hunks']} via "
                            f"{', '.join(s.kind for s in path[-3:])}")
                    continue
                if key(result) == key(best):
                    level.append((code, path))
                if key(result) == key(cur) and rng.random() < neutral:
                    cur_text, cur, cur_path = text, result, path
                elif result["score"] >= cur["score"] - 0.5 and rng.random() < 0.02:
                    cur_text, cur, cur_path = text, result, path
                stale += 1
                if stale > STALE:
                    stale = 0
                    if rng.random() < 0.5:
                        cur_text, cur, cur_path = prefix + best_code + suffix, best, best_path
                    else:
                        cur_text, cur, cur_path = base, init, []
        pool.close()
        searched = time.time() - began
        final = None
        scorer = Scorer(subject, unit, work / "main")

        def smallest(code, good):
            """`code` minimised to what the whole file still finds good. The reduced unit may choose the
            hunks; when the whole file disagrees with it, the whole file chooses them."""
            for score in dict.fromkeys((scorer.fast if unit else None, scorer.full)):
                if score is None:
                    continue
                one = (lambda c: score([c])[0]) if score == scorer.fast else score
                result = minimise(lambda c: None if "error" in (r := one(c)) else r, first, code, good)
                check = scorer.full(result)
                if "error" not in check and good(check):
                    return result, check
            return code, scorer.full(code)

        if exact_code is not None:
            if not scorer.full(exact_code).get("exact"):
                log("exact find does not reproduce in a fresh compile; dropped")
                exact_code, best = None, init
            else:
                final, _ = smallest(exact_code, lambda r: r["exact"])
                log(f"minimised: {len(hunks_of(first, exact_code)[2])} -> {len(hunks_of(first, final)[2])} hunks")
        elif key(best) > key(init):
            floor = key(best)
            final, best = smallest(best_code, lambda r: key(r) >= floor)
        exact = exact_code is not None and final is not None
        return finish(Found(final, best, exact, best_path, dict(gains), tried, duplicates, round(tried / searched, 2)))
    finally:
        # Never terminate(): while the task handler is still writing a task larger than the pipe,
        # Pool's drain can see the pipe empty between two writes, stop, and then wait for that
        # writer for ever. close() lets the workers take what is queued and exit by themselves.
        pool.close()
        pool.join()


# --- one function of a project.Game ----------------------------------------

def definition(function, tu):
    """The reduced.Definition of `function` in its parsed file."""
    name = function.name.split("::")[-1]
    found = [c for c in reduced.functions(tu, function.unit) if c.spelling == name]
    if len(found) > 1:
        found = [c for c in found if c.mangled_name == function.symbol]
    if len(found) != 1:
        raise LookupError(f"{function.name}: {len(found)} definitions in {project.shown(function.unit)}")
    return reduced.Definition(found[0])


def search(function, work, log=lambda m: None, **options):
    """(Found or None when the function is exact already, the result of its text as it is, the file's new text or None)"""
    src, raw = function.unit, function.unit.read_bytes()
    if not raw.isascii():
        raise ValueError(f"{src.name} is not ASCII; the permuter works on latin-1 text and would rewrite it")
    text = raw.decode("latin-1").replace("\r\n", "\n")
    parser = mutate.Parser(src, project.game.analysis_args(src))
    tu = parser.parse(text)
    place = definition(function, tu)
    start, end = place.start, place.end
    subject = Subject(function, text, start, end)
    shutil.rmtree(work, ignore_errors=True)
    try:
        init = subject.full(text[start:end], work / "main")
        if "error" in init:
            raise ValueError("the function does not compile (or is not in the object): " + init["error"])
        log(f"start {init['score']}% hunks {init['hunks']}")
        if init["exact"]:
            return None, init, None
        unit = fitted(src, text, start, end, tu, work / "unit", function.symbol, work / "main/out.obj", log)
        found = walk(subject, unit, parser, tu, src, place.name, text, start, end, init, work, lambda found: found,
                     log=log, **options)
        return found, init, None if found.code is None else text[:start] + found.code + text[end:]
    finally:
        shutil.rmtree(work, ignore_errors=True)


def closest(count):
    """The functions that differ, the closest first, without those that have no object to say how close they are."""
    rows = []
    for function in project.game.functions([]):
        obj = project.game.object(function)
        result = Subject(function, "", 0, 0).measure(obj) if obj else {"error": "no object"}
        if "error" not in result and not result["exact"]:
            rows.append((key(result), function))
    rows.sort(key=lambda row: row[0], reverse=True)
    return [function for _, function in rows][:count or None]


def main(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("functions", nargs="*", metavar="NAME", help="address, source name or linker name")
    p.add_argument("--batch", type=int, nargs="?", const=0, metavar="N", help="the N closest functions that differ (all)")
    p.add_argument("--minutes", type=float, default=10.0, help="search time per function")
    p.add_argument("--workers", type=int, help="compile processes (default nproc - 2)")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--neutral", type=float, default=0.15, help="probability of accepting an equal score")
    p.add_argument("--unnatural", action="store_true", help="also try mutations that no one would write, as a probe")
    args = p.parse_args(argv)
    if bool(args.functions) == (args.batch is not None):
        p.error("name functions or use --batch")
    out = Path(project.game.build) / "permute"
    out.mkdir(parents=True, exist_ok=True)
    journal = out / "journal.jsonl"
    if args.functions:
        try:
            todo = [project.one_function(selector) for selector in args.functions]
        except LookupError as error:
            sys.exit(str(error))
    else:
        done = {json.loads(line)["symbol"] for line in journal.read_text().splitlines()} if journal.is_file() else set()
        todo = [function for function in closest(args.batch) if function.symbol not in done]
        print(f"{len(todo)} functions to search ({len(done)} in {project.shown(journal)})", flush=True)
    for function in todo:
        began = time.time()

        def log(message):
            print(f"{time.strftime('%H:%M:%S')} [{function.name}] {message}", file=sys.stderr, flush=True)

        row = {"symbol": function.symbol, "name": function.name, "file": str(project.shown(function.unit))}
        try:
            found, init, text = search(function, out / f"work-{os.getpid()}", log, minutes=args.minutes, seed=args.seed,
                                       workers=args.workers, neutral=args.neutral, unnatural=args.unnatural)
            best = found.result if found else init
            row.update(exact=best["exact"], start=init["score"], score=best["score"], start_hunks=init["hunks"],
                       hunks=best["hunks"])
            if found:
                row.update(tried=found.tried, rate=found.rate, path=[s.kind for s in found.path],
                           safe=all(s.safe and s.natural for s in found.path))
            if text and (row["exact"] or row["safe"]):
                patch = "".join(difflib.unified_diff(function.unit.read_text(encoding="latin-1").splitlines(True),
                                                     text.splitlines(True), "a/" + row["file"], "b/" + row["file"]))
                path = out / (re.sub(r"\W", "_", function.name)[:80] + ".patch")
                path.write_text(patch, encoding="latin-1")
                row["patch"] = str(project.shown(path))
                print(patch)
        except (ValueError, LookupError) as error:
            row["error"] = str(error)[:300]
        row["seconds"] = round(time.time() - began, 1)
        with journal.open("a") as stream:
            stream.write(json.dumps(row) + "\n")
        print(json.dumps(row), flush=True)
