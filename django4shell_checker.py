#!/usr/bin/env python3
"""Django4Shell Checker - is this Django project exposed to CVE-2026-124827?

Checks the Django version, finds RasterField models and the forms, admin classes and serializers
that may accept input for them, and lists Python startup files that attackers could plant.
The code is parsed, never executed.
"""
import argparse
import ast
import re
import sys
from pathlib import Path

FIXED = {(6, 1): 4, (6, 0): 11, (5, 2): 20}
PIN = re.compile(r"^\s*django\s*==\s*([\d.]+)", re.I | re.M)
LOCK = re.compile(r'name = "django"\s+version = "([\d.]+)"', re.I)
SKIP = {"node_modules", ".git", "migrations"}
STARTUP = {"sitecustomize.py", "usercustomize.py"}


def check_version(version):
    parts = [int(x) for x in version.split(".") if x] + [0, 0]
    branch, patch = tuple(parts[:2]), parts[2]
    if branch in FIXED:
        return "fixed" if patch >= FIXED[branch] else "vulnerable"
    return "potentially vulnerable" if branch < (5, 2) else "unknown"


def find_versions(root):
    out = []
    files = [*root.rglob("requirements*.txt"), *root.rglob("poetry.lock"), *root.rglob("uv.lock")]
    for path in files:
        text = path.read_text(errors="replace")
        for m in (PIN if path.suffix == ".txt" else LOCK).finditer(text):
            out.append((str(path), m[1], check_version(m[1])))
    return out


def name_of(node):
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def classes(root):
    for path in root.rglob("*.py"):
        if SKIP & set(path.relative_to(root).parts) or "site-packages" in path.parts:
            continue
        try:
            tree = ast.parse(path.read_text(errors="replace"))
        except SyntaxError:
            print(f"[WARN] could not parse {path}", file=sys.stderr)
            continue
        yield path, tree, [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]


def scan_code(root):
    """Return (models with a RasterField, places that may write to them)."""
    parsed, models, writers = list(classes(root)), {}, []
    for path, _, class_list in parsed:
        for c in class_list:
            for item in c.body:
                value = getattr(item, "value", None)
                if isinstance(value, ast.Call) and name_of(value.func) == "RasterField":
                    models[c.name] = f"{path}:{item.lineno}"
    for path, tree, class_list in parsed:
        for c in class_list:
            for meta in (m for m in c.body if isinstance(m, ast.ClassDef) and m.name == "Meta"):
                for item in meta.body:
                    if isinstance(item, ast.Assign) and name_of(item.targets[0]) == "model" and name_of(item.value) in models:
                        writers.append((f"{path}:{c.lineno}", f"form or serializer {c.name} uses {name_of(item.value)}"))
            for d in c.decorator_list:
                if isinstance(d, ast.Call) and name_of(d.func) == "register":
                    writers += [(f"{path}:{c.lineno}", f"admin {c.name} registers {name_of(x)}")
                                for x in d.args if name_of(x) in models]
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and ast.unparse(n.func).endswith("site.register") and n.args and name_of(n.args[0]) in models:
                writers.append((f"{path}:{n.lineno}", f"admin registers {name_of(n.args[0])}"))
    return models, writers


def startup_files(folder):
    """Files Python runs at startup. Some .pth files are legitimate, so review each one."""
    return sorted(str(p) for p in Path(folder).rglob("*") if p.is_file() and (p.name in STARTUP or p.suffix == ".pth"))


def verdict(versions, models, writers):
    statuses = {s for _, _, s in versions}
    if not models:
        return "No RasterField model found: this project does not meet the main exposure condition"
    if statuses == {"fixed"}:
        return "RasterField is used, but the pinned Django version is fixed"
    return ("EXPOSED: user input may reach a RasterField. Upgrade now" if writers
            else "REVIEW: RasterField is used, but no form, admin or serializer was found")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("project", type=Path)
    p.add_argument("--startup-dir", help="also list startup files here, for example site-packages")
    a = p.parse_args()
    if not a.project.is_dir():
        p.error(f"{a.project} is not a folder")
    versions = find_versions(a.project)
    models, writers = scan_code(a.project)
    for source, version, status in versions:
        print(f"[VERSION] Django {version}: {status} ({source})")
    if not versions:
        print("[VERSION] no pinned Django version found")
    for model, place in models.items():
        print(f"[MODEL] {model} has a RasterField ({place})")
    for place, text in writers:
        print(f"[INPUT] {text} ({place})")
    for path in startup_files(a.startup_dir) if a.startup_dir else []:
        print(f"[STARTUP] review {path}")
    result = verdict(versions, models, writers)
    print(f"Verdict: {result}")
    sys.exit(1 if result.startswith("EXPOSED") else 0)


if __name__ == "__main__":
    main()
