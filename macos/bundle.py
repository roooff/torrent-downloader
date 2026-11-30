#!/usr/bin/env python3
"""Copies aria2, ClamAV and Python from Homebrew into the app, so it needs nothing else."""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

BREW = Path(subprocess.check_output(["brew", "--prefix"], text=True).strip())
app = Path(sys.argv[1])
resources = app / "Contents" / "Resources"
libraries = app / "Contents" / "Frameworks"
binaries = resources / "bin"
version = f"python{sys.version_info.major}.{sys.version_info.minor}"
for folder in (libraries, binaries, resources / "certs", resources / "licenses"):
    folder.mkdir(parents=True, exist_ok=True)

todo, copied, formulae = [], {}, set()


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def note_formula(source):
    parts = source.parts
    if "Cellar" in parts:
        i = parts.index("Cellar")
        formulae.add((parts[i + 1], parts[i + 2]))


def copy(source, target):
    source = source.resolve()
    note_formula(source)
    shutil.copyfile(source, target)
    target.chmod(0o755)
    todo.append((target, source))
    return target


def library(source, name):
    real = source.resolve()
    if real not in copied:
        copied[real] = copy(real, libraries / name)
    return copied[real]


def find(dependency, origin):
    if dependency.startswith("@"):
        tail = dependency.split("/", 1)[1]
        for folder in (origin.parent, origin.parent.parent / "lib", BREW / "lib", BREW / "opt/clamav/lib"):
            if (folder / tail).exists():
                return folder / tail
        raise SystemExit(f"Cannot find {dependency} needed by {origin}")
    return Path(dependency)


# --- programs --------------------------------------------------------------
for name in ("aria2c", "clamscan", "freshclam"):
    copy(BREW / "bin" / name, binaries / name)

framework = Path(sys.base_prefix)
copy(framework / "Resources/Python.app/Contents/MacOS/Python", binaries / "python3")
stdlib = resources / "python" / "lib" / version
shutil.copytree(framework / "lib" / version, stdlib, symlinks=False, ignore=shutil.ignore_patterns(
    "__pycache__", "test", "tests", "idlelib", "tkinter", "turtledemo", "ensurepip", "site-packages",
    "config-*", "_tkinter*", "_test*", "xxlimited*", "pydoc_data"))
note_formula((framework / "lib").resolve())
for extension in (stdlib / "lib-dynload").glob("*.so"):
    todo.append((extension, framework / "lib" / version / "lib-dynload" / extension.name))
    extension.chmod(0o755)

# aria2 loads this OpenSSL module by name while running, so nothing links to it.
modules = libraries / "ossl-modules"
modules.mkdir(exist_ok=True)
copy(BREW / "opt/openssl@4/lib/ossl-modules/legacy.dylib", modules / "legacy.dylib")

# --- their libraries, rewritten to be found inside the app ------------------
while todo:
    target, origin = todo.pop()
    lines = run("otool", "-L", str(target)).splitlines()[1:]
    own = run("otool", "-D", str(target)).splitlines()[1:]
    for line in lines:
        dependency = line.strip().split(" (")[0]
        if dependency.startswith(("/usr/lib/", "/System/")) or dependency in own:
            continue
        source = find(dependency, origin)
        name = "libpython.dylib" if source.name == "Python" else Path(dependency).name
        inside = library(source, name)
        relative = os.path.relpath(inside, target.parent)
        run("install_name_tool", "-change", dependency, f"@loader_path/{relative}", str(target))
    if own:
        run("install_name_tool", "-id", f"@loader_path/{target.name}", str(target))
    commands = run("otool", "-l", str(target)).split("cmd LC_RPATH")[1:]
    for command in commands:
        rpath = command.split("path ", 1)[1].split(" (offset")[0]
        run("install_name_tool", "-delete_rpath", rpath, str(target))

# --- certificates and licenses ---------------------------------------------
shutil.copyfile(BREW / "etc/ca-certificates/cert.pem", resources / "certs/cert.pem")
shutil.copytree(BREW / "etc/clamav/certs", resources / "certs/clamav", dirs_exist_ok=True)

notice = ["Torrent for Mac includes these separate programs and libraries, each under its own license.",
          "Their exact versions and where to get the source code:", ""]
for name, release in sorted(formulae):
    folder = BREW / "Cellar" / name / release
    # The recipe kept next to the installed version names the exact source it was built from.
    recipe = (folder / ".brew" / f"{name}.rb").read_text()
    url = re.search(r'^  (?:stable do\s+)?url "([^"]+)"', recipe, re.M)
    license_line = re.search(r'^  license (.+)$', recipe, re.M)
    notice.append(f"{name} {release} | license: {license_line.group(1) if license_line and not license_line.group(1).endswith(('[', '{')) else 'see the license files'} "
                  f"| source: {url.group(1) if url else 'see the Homebrew recipe'}")
    for file in folder.iterdir():
        if file.is_file() and file.name.upper().startswith(("LICENSE", "COPYING", "NOTICE")):
            shutil.copyfile(file, resources / "licenses" / f"{name}-{file.name}")
(resources / "licenses/NOTICE.txt").write_text("\n".join(notice) + "\n")

# Changed files must be signed again or Apple Silicon refuses to run them.
for file in [*libraries.rglob("*.dylib"), *binaries.iterdir(), *(stdlib / "lib-dynload").glob("*.so")]:
    run("codesign", "--force", "--sign", "-", str(file))
print("\n".join(notice[3:]))
