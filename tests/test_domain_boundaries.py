"""The domain's only filesystem boundary is its read-only workspace module."""

import ast
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = ROOT / "src/autopsy/domain"
READS = {
    "exists",
    "getsize",
    "isdir",
    "isfile",
    "lexists",
    "glob",
    "iglob",
    "is_dir",
    "is_file",
    "is_symlink",
    "iterdir",
    "listdir",
    "lstat",
    "open",
    "read",
    "read_bytes",
    "read_text",
    "readlink",
    "rglob",
    "scandir",
    "stat",
    "walk",
}
WRITES = {
    "chmod",
    "link_to",
    "mkdir",
    "makedirs",
    "hardlink_to",
    "rmtree",
    "remove",
    "rename",
    "rmdir",
    "symlink_to",
    "touch",
    "unlink",
    "write",
    "writelines",
    "write_bytes",
    "write_text",
}


def filesystem_violations(path: Path) -> list[str]:
    tree = ast.parse(path.read_text())
    workspace = path == DOMAIN / "workspace.py"
    aliases = {
        alias.asname or alias.name: alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        and node.module in {"os", "os.path", "io", "glob", "shutil", "builtins"}
        for alias in node.names
    }
    violations = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        func = call.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if isinstance(func, ast.Name):
            name = aliases.get(name, name)
        # Domain member IDs also have a resolve(raw_id) method.
        resolves_path = name == "resolve" and (
            not call.args
            or (isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, bool))
        )
        if (
            name == "remove"
            and isinstance(func, ast.Attribute)
            and ast.unparse(func) != "os.remove"
        ):
            continue  # list/set removal
        write = name in WRITES or ast.unparse(func) in {
            "os.replace",
            "shutil.move",
            "shutil.copy",
            "shutil.copy2",
        }
        if name == "open" and workspace:
            # Path.open(mode) and open(path, mode) have different positional signatures.
            index = 0 if isinstance(func, ast.Attribute) else 1
            mode = next((k.value for k in call.keywords if k.arg == "mode"), None)
            if mode is None and len(call.args) > index:
                mode = call.args[index]
            write = mode is not None and not (
                isinstance(mode, ast.Constant) and mode.value in ("r", "rt", "rb")
            )
        unbounded = name in {"read_bytes", "read_text"} or (name == "read" and not call.args)
        if write or unbounded or (not workspace and (name in READS or resolves_path)):
            violations.append(f"{path.relative_to(DOMAIN)}:{call.lineno} {name}")
    return violations


def test_workspace_owns_domain_filesystem_calls() -> None:
    violations = [
        issue for path in sorted(DOMAIN.rglob("*.py")) for issue in filesystem_violations(path)
    ]
    assert not violations, "\n" + "\n".join(violations)


@pytest.mark.parametrize("package", ["static", "readers", "storage", "ai", "jobs", "api", "web"])
def test_gate_rejects_domain_adapter_imports(tmp_path: Path, package: str) -> None:
    gate = tmp_path / "scripts/check_import_ban.py"
    gate.parent.mkdir()
    shutil.copy(ROOT / "scripts/check_import_ban.py", gate)
    phase = tmp_path / "src/autopsy/domain/phases/example.py"
    phase.parent.mkdir(parents=True)
    statements = (
        f"import autopsy.{package}",
        f"from autopsy.{package}.example import run",
        f"from autopsy import {package} as adapter",
        f"from ... import {package}",
    )
    phase.write_text("def example():\n" + "".join(f"    {statement}\n" for statement in statements))
    result = subprocess.run([sys.executable, gate], capture_output=True, text=True)
    assert result.returncode == 1, result.stdout
    for line in range(2, len(statements) + 2):
        assert f"domain/phases/example.py:{line}" in result.stdout


def test_domain_host_validation_does_not_write_a_suffix_cache(tmp_path: Path, monkeypatch) -> None:
    cache = tmp_path / "suffix-cache"
    monkeypatch.setenv("TLDEXTRACT_CACHE", str(cache))
    subprocess.run(
        [
            sys.executable,
            "-c",
            "from autopsy.domain.url_hygiene import clean_host\n"
            "assert clean_host('example.org') == 'example.org'",
        ],
        check=True,
    )
    assert not cache.exists()


def test_analysis_ports_are_required_arguments() -> None:
    violations = []
    ports = {"AnalysisTools", "ToolRegistry"}
    for path in sorted(DOMAIN.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = [*node.args.posonlyargs, *node.args.args]
                defaults = dict(
                    zip([a.arg for a in args[-len(node.args.defaults) :]], node.args.defaults)
                )
                defaults.update(
                    (arg.arg, default)
                    for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults)
                    if default is not None
                )
                for arg in [*args, *node.args.kwonlyargs]:
                    if (
                        arg.annotation
                        and ast.unparse(arg.annotation) in ports
                        and arg.arg in defaults
                    ):
                        violations.append(f"{path.name}:{node.lineno} default for {arg.arg}")
            if (
                isinstance(node, ast.AnnAssign)
                and ast.unparse(node.annotation) in ports
                and (node in tree.body or node.value is not None)
            ):
                violations.append(f"{path.name}:{node.lineno} global or field default")
            if isinstance(node, ast.Name) and node.id in {
                "DEFAULT_ANALYSIS",
                "REGISTRY",
                "STATIC_ANALYSIS",
            }:
                violations.append(f"{path.name}:{node.lineno} global {node.id}")
    assert not violations, "\n".join(violations)


def test_pipeline_import_does_not_load_composition_or_adapters() -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys\n"
            "import autopsy.domain.pipeline\n"
            "for name in ('autopsy.composition', 'autopsy.static', 'autopsy.readers'):\n"
            "    assert not any(m == name or m.startswith(name + '.') for m in sys.modules), name\n",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
