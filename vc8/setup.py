"""Download the compiler of a game and what belongs to it, each part checked against vc8/toolchain.json.

    python3 vc8/setup.py FOLDER [--game ROOT] [PART...]

--game stands for the COMPILER, the COMPILERS and the LIBRARIES that ROOT/tools/settings.py names. FOLDER gets one directory per part. A part that is already there and unchanged is left alone.

    msvc8          the compiler, linker and headers of Visual C++ 2005 SP1, with its Platform SDK
    msvc8-rtm      the compiler of the first release, for libraries that were built with it
    msvc71         the compiler, linker and headers of Visual C++ 2003, with its Platform SDK
    msvc71-sp1     the same of its service pack 1
    msvc8-runtime  libcmt.lib and libcpmt.lib of the security update KB971090 (needs 7-Zip)
    dxsdk-aug2007  headers and x86 libraries of the DirectX SDK of August 2007, in dxsdk/
    dxsdk-apr2006  the same of April 2006, for a game that imports d3dx9_30.dll (needs 7-Zip)
    nvapi          NVIDIA's nvapi.lib and its license
    d3dx9          Microsoft's shader compiler, two DLLs in their cabinets (100 MB to download; needs 7-Zip)
    wibo           bin/wibo, which runs the compiler on Linux
    objdiff        bin/objdiff-cli, which compares two objects
    libogg-1.1.3, libvorbis-1.2.0
                   the sources of a library that games were built with, from Xiph.Org's repositories. They go into
                   ROOT/src/lib

Without a PART or a game it installs msvc8, dxsdk-aug2007 and wibo. Needs git, but no Python packages. A game's match.py calls
sources() too, so that nothing is compiled without them.
"""
import argparse
import hashlib
import json
import os
import runpy
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vc8 import compilers  # noqa: E402  (needs the path above)

PINS = Path(__file__).with_name("toolchain.json")
DEFAULT = ("msvc8", "dxsdk-aug2007", "wibo")
FETCHED = {}  # {path: sha256} of what sources() put below src/: the checks of a game's own source leave it alone


def pins():
    return json.loads(PINS.read_text())


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def is_alias(path):
    """Is it a link of casefold.py: to the file beside it that has the same name but for upper and lower case?"""
    target = os.readlink(path)
    return target != path.name and target.casefold() == path.name.casefold()


def tree_digest(folder):
    """One hash of every file's path and content below a folder, without casefold.py's aliases; None for a missing folder or
    another link in it."""
    folder = Path(folder)
    if not folder.is_dir() or folder.is_symlink():
        return None
    result = hashlib.sha256()
    for path in sorted(folder.rglob("*")):
        if path.is_symlink():
            if not is_alias(path):
                return None
        elif path.is_file():
            result.update(path.relative_to(folder).as_posix().encode() + b"\0" + sha256(path).encode() + b"\n")
    return result.hexdigest()


def changed(part, folder):
    """The files and folders of a part that are missing or not as pinned."""
    wrong = [name for name, pin in part.get("files", {}).items()
             if not (folder / name).is_file() or sha256(folder / name) != pin["sha256"]]
    return wrong + [name for name, pin in part.get("trees", {}).items() if tree_digest(folder / name) != pin["sha256"]]


def download(url, target):
    import urllib.request   # here, because the games check their toolchain with this module before every compile
    print(f"Downloading {url}", flush=True)
    request = urllib.request.Request(url, headers={"User-Agent": "decomp-tools-setup"})
    for delay in (5, 15, 45, None):
        try:
            with urllib.request.urlopen(request, timeout=60) as response, target.open("wb") as output:
                shutil.copyfileobj(response, output)
            return
        except urllib.error.HTTPError as error:
            # An overloaded server answers 429 or 5xx; anything else does not go away by itself.
            if delay is None or (error.code != 429 and error.code < 500):
                raise
            print(f"HTTP {error.code}, next try in {delay} s", flush=True)
            time.sleep(delay)


def run(*command):
    result = subprocess.run([str(word) for word in command], capture_output=True, text=True)
    if result.returncode:
        lines = (result.stderr or result.stdout).strip().splitlines()
        raise ValueError(f"{command[0]} failed: {lines[-1] if lines else result.returncode}")


def from_git(part, staged, work):
    """Copy the part's files and folders out of one commit, and download nothing else of the repository."""
    source, checkout = part["git"], work / "git"
    items = {**part.get("files", {}), **part.get("trees", {})}
    print(f"Fetching {source['url']} at {source['commit']}", flush=True)
    git = ("git", "-C", checkout, "-c", "core.autocrlf=false")
    run("git", "init", "-q", checkout)
    run(*git, "remote", "add", "origin", source["url"])
    run(*git, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", source["commit"])
    # A sparse checkout gets all its files in one request, "checkout COMMIT -- FILES" one by one.
    run(*git, "sparse-checkout", "set", "--no-cone", *("/" + pin["from"] for pin in items.values()))
    run(*git, "checkout", "-q", source["commit"])
    for name, pin in items.items():
        (staged / name).parent.mkdir(parents=True, exist_ok=True)
        (checkout / pin["from"]).rename(staged / name)


def from_package(part, staged, work):
    """Take files and folders out of a self-extracting package. 7-Zip opens each layer as data; nothing is run."""
    seven = shutil.which("7zz") or shutil.which("7z")
    if seven is None:
        raise ValueError("7-Zip is needed for this part (package p7zip-full or 7zip)")

    def extract(archive, member, folder):
        run(seven, "e", "-y", "-bd", f"-o{folder}", "--", archive, member)
        if (folder / member).is_symlink() or not (folder / member).is_file():
            raise ValueError(f"{archive.name} has no {member}")
        return folder / member

    package = work / "package"
    download(part["package"]["url"], package)
    if sha256(package) != part["package"]["sha256"]:
        raise ValueError("the download is not the pinned file")
    for depth, layer in enumerate(part["package"]["layers"]):
        inner = extract(package, layer, work / f"layer{depth}")
        package.unlink()    # the layers are large
        package = inner
    for name, pin in part.get("files", {}).items():
        (staged / name).parent.mkdir(parents=True, exist_ok=True)
        extract(package, pin["from"], work / "members").rename(staged / name)
    if trees := part.get("trees"):
        run(seven, "x", "-y", "-bd", f"-o{work / 'trees'}", "--", package, *(pin["from"] for pin in trees.values()))
        for name, pin in trees.items():
            (staged / name).parent.mkdir(parents=True, exist_ok=True)
            (work / "trees" / pin["from"]).rename(staged / name)


def from_url(part, staged, _):
    for name, pin in part["files"].items():
        (staged / name).parent.mkdir(parents=True, exist_ok=True)
        download(pin["from"], staged / name)
        (staged / name).chmod(0o755)


def install(name, target):
    """Install one part below target. Nothing there changes before the whole part is checked."""
    part = pins()[name]
    folder = target / part.get("folder", name)
    if not changed(part, folder):
        print(f"{part['name']}: already installed")
        return
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".setup-", dir=target) as work:
        staged = Path(work) / "staged"
        source = from_git if "git" in part else from_package if "package" in part else from_url
        source(part, staged, Path(work))
        wrong = changed(part, staged)
        if wrong:
            raise ValueError(f"{part['name']}: not the pinned content: {', '.join(wrong)}")
        # A folder can hold more than one part, so replace only what this part owns.
        for item in [*part.get("files", {}), *part.get("trees", {})]:
            old = folder / item
            if old.is_symlink() or old.is_file():
                old.unlink()
            elif old.is_dir():
                shutil.rmtree(old)
            old.parent.mkdir(parents=True, exist_ok=True)
            (staged / item).rename(old)
    print(f"Installed {part['name']} in {folder}")


def sources(target, *names):
    """Have those of these parts that are sources below target, and nothing else in their folders; returns target. Says
    nothing when they are there. For a game's match.py, so several may run at once."""
    names = [name for name in names if pins()[name].get("source")]
    for name in names:
        part = pins()[name]
        FETCHED.update({(target / part.get("folder", name) / file).resolve(): pin["sha256"] for file, pin in part["files"].items()})

    def missing():
        return [name for name in names if changed(pins()[name], target / pins()[name].get("folder", name))]
    if not missing():
        return target
    import contextlib
    import fcntl
    target.mkdir(parents=True, exist_ok=True)
    lock = os.open(target, os.O_RDONLY)  # the folder itself: a game's src/ may hold no other file
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with contextlib.redirect_stdout(sys.stderr):
            for name in missing():
                shutil.rmtree(target / pins()[name].get("folder", name), ignore_errors=True)  # another version's files
                install(name, target)
    except (OSError, ValueError) as error:
        sys.exit(f"setup: {error}")
    finally:
        os.close(lock)
    return target


def of_game(root):
    """The parts that a game names in its tools/settings.py."""
    settings = runpy.run_path(str(root / "tools/settings.py"))
    return [compilers.get(settings["COMPILER"]).folder, *settings.get("COMPILERS", {}).values(), *settings["LIBRARIES"]]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    parser.add_argument("part", nargs="*", help="default: " + " ".join(DEFAULT))
    parser.add_argument("--game", type=Path, metavar="ROOT", help="also what ROOT/tools/settings.py names")
    args = parser.parse_args(argv)
    parts = [*(of_game(args.game) if args.game else ()), *args.part] or DEFAULT
    unknown = set(parts) - set(pins())
    if unknown:
        parser.error(f"unknown part {', '.join(sorted(unknown))}; there are {', '.join(pins())}")
    try:
        for name in parts:
            if not pins()[name].get("source"):
                install(name, args.folder.resolve())
            elif not args.game:
                parser.error(f"{name} goes into a game's src/lib: give --game")
        if args.game:
            sources(args.game / "src/lib", *parts)
    except (OSError, ValueError) as error:
        sys.exit(f"setup: {error}")


if __name__ == "__main__":
    main()
