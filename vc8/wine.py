"""Wine, for the programs of the toolchain that wibo can't run: the resource compiler, and the linker when it writes a PDB."""
import fcntl
import os
import shutil
import subprocess


def installed():
    return shutil.which("wine") is not None


def runner(toolchain):
    """(wine, its environment), with a prefix of its own in the toolchain's folder, which is made on first use."""
    prefix = toolchain / "wine"
    prefix.mkdir(parents=True, exist_ok=True)
    environment = {**os.environ, "WINEPREFIX": str(prefix.resolve()), "WINEDEBUG": "-all", "WINEDLLOVERRIDES": "winemenubuilder.exe=d"}
    with (prefix / ".lock").open("w") as lock:  # processes that start together must not all create it
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not (prefix / ".ready").is_file():
            subprocess.run(["wine", "wineboot", "-i"], env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True, timeout=300)
            (prefix / ".ready").touch()
    return "wine", environment


def run(command, toolchain, **options):
    """Run a Windows program to its end; the finished process, with its text output."""
    program, environment = runner(toolchain)
    return subprocess.run([program, *map(str, command)], env=environment, capture_output=True, text=True, errors="replace", **options)
