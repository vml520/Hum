"""The documentation rules in CONTRIBUTING.md that a machine can check."""
import argparse
import ast
import importlib
import inspect
import io
import re
import tokenize
from pathlib import Path

import hum
from hum.cli import build_parser
from hum.wire import Msg

ROOT = Path(__file__).resolve().parents[1]
DOCS = ("README.md", "SPEC.md", "SECURITY.md", "CONTRIBUTING.md")
CODE = sorted(p for p in (ROOT / "hum").glob("*.py") if p.name != "__main__.py")
MINOR = ".".join(hum.__version__.split(".")[:2])          # "0.3" for 0.3.x


def doc(name: str) -> str:
    return (ROOT / name).read_text()


def prose(path: Path) -> str:
    """A module's comments and docstrings."""
    src = path.read_text()
    parts = [t.string for t in tokenize.generate_tokens(io.StringIO(src).readline) if t.type == tokenize.COMMENT]
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            parts.append(ast.get_docstring(node) or "")
    return "\n".join(parts)


def all_prose():
    return [(name, doc(name)) for name in DOCS] + [(f"hum/{p.name}", prose(p)) for p in CODE]


def outside_code_blocks(markdown: str):
    fenced = False
    for line in markdown.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced:
            yield line


def anchors(markdown: str) -> set:
    """Heading anchors as GitHub makes them."""
    return {re.sub(r"[^\w\- ]", "", m.group(1).strip().lower()).replace(" ", "-")
            for m in map(re.compile(r"#{1,6}\s+(.*)").match, outside_code_blocks(markdown)) if m}


def version(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


# ------------------------------------------------------------------ versions
def test_one_current_version_everywhere():
    assert re.search(r'^version = "([^"]+)"', doc("pyproject.toml"), re.M).group(1) == hum.__version__
    assert f"Technical Specification — v{hum.__version__}" in doc("SPEC.md")
    assert f"**Status: v{MINOR}," in doc("README.md")
    for name in ("README.md", "SPEC.md"):
        assert re.findall(r"\*\*v(\d+\.\d+)[^*\n]*\(current\)", doc(name)) == [MINOR], f"{name}: roadmap's current"
    assert set(re.findall(r"(?:Hum v|what v)(\d+\.\d+)", doc("SECURITY.md"))) == {MINOR}


def test_planned_work_names_a_future_version():
    future = re.compile(r"\b(planned|not yet|can't yet|will|later)\b", re.I)
    stale = [f"{name}: {s.strip()[:110]}"
             for name, text in all_prose()
             for s in re.split(r"(?<=[.;!?])\s+|\n", text) if future.search(s) and "**Status:" not in s
             for v in re.findall(r"\bv(\d+\.\d+)\b", s) if version(v) <= version(MINOR)]
    assert not stale, "future work tied to a version that has shipped:\n" + "\n".join(stale)


def test_python_and_dependencies_match_pyproject():
    pyproject, readme = doc("pyproject.toml"), doc("README.md")
    python = re.search(r'requires-python = ">=([\d.]+)"', pyproject).group(1)
    assert f"Requires Python {python}+" in readme
    tested = re.findall(r'"(\d+\.\d+)"', re.search(r"python: \[(.*)\]", doc(".github/workflows/tests.yml")).group(1))
    assert min(tested, key=version) == python, "CI must test the oldest Python version pyproject.toml allows"
    deps = re.findall(r'"([A-Za-z0-9_.-]+)[<>=!~]', re.search(r"^dependencies = \[(.*)\]", pyproject, re.M).group(1))
    only = re.search(r"Its only dependency is ([^.(]+)", readme)
    assert only and len(deps) == 1 and deps[0] in only.group(1)


# ------------------------------------------------------------------ links and references
def test_links_and_anchors_resolve():
    broken = []
    for name in DOCS:
        for target in re.findall(r"\]\(([^)\s]+)\)", doc(name)):
            if re.match(r"[a-z]+:", target):
                continue                                        # external: checked before a release
            path, _, frag = target.partition("#")
            dest = ROOT / path if path else ROOT / name
            if not dest.exists() or (frag and frag not in anchors(dest.read_text())):
                broken.append(f"{name}: {target}")
    assert not broken, broken


def test_section_references_exist():
    sections = set(re.findall(r"^#{2,3} (\d+(?:\.\d+)?)[. ]", doc("SPEC.md"), re.M))
    refs = re.compile(r"(RFC \d+ )?§(\d+(?:\.\d+)*)(?:[-–](\d+(?:\.\d+)*))?")
    missing = [f"{name}: §{ref}" for name, text in all_prose()
               for rfc, first, last in refs.findall(text) if not rfc
               for ref in (first, last) if ref and ref not in sections]
    assert not missing, missing


# ------------------------------------------------------------------ the docs match the code
def cli_commands() -> dict:
    """{("target", "init"): {"--anchor", ...}, ("audit",): {...}}"""
    def options(parser):
        return {o for a in parser._actions for o in a.option_strings}

    def subcommands(parser):
        return next((a.choices for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)

    out = {}
    for role, rp in subcommands(build_parser()).items():
        cmds = subcommands(rp)
        out.update({(role, c): options(cp) for c, cp in cmds.items()} if cmds else {(role,): options(rp)})
    return out


def test_documented_commands_and_options_exist():
    commands, wrong = cli_commands(), []
    for name in DOCS:
        for m in re.finditer(r"\bhum (target|source|tpm|audit)\b([^`#|;\n]*)", doc(name)):
            words = re.split(r"\bhum ", m.group(2))[0].split()
            key = (m.group(1),) if m.group(1) == "audit" else (m.group(1), words[0] if words else "")
            if key not in commands:
                wrong.append(f"{name}: hum {' '.join(key)}")
                continue
            wrong += [f"{name}: hum {' '.join(key)} {flag}" for w in words
                      for flag in re.findall(r"^\[?(--[a-z][\w-]*)", w) if flag not in commands[key]]
    assert not wrong, wrong
    row = next(line for line in doc("SPEC.md").splitlines() if "`hum` CLI" in line)
    assert all(key[-1] in row for key in commands), "SPEC §8 lists every command"


def test_python_examples_use_real_names():
    names = {}
    for p in CODE:
        mod = hum if p.stem == "__init__" else importlib.import_module(f"hum.{p.stem}")
        names.update({n: v for n, v in vars(mod).items() if not n.startswith("_") and not inspect.ismodule(v)})
    wrong = []
    for code in re.findall(r"```python\n(.*?)```", doc("README.md"), re.S):
        tree = compile(code, "README.md", "exec", ast.PyCF_ONLY_AST | ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "hum":
                mod = importlib.import_module(node.module)
                wrong += [f"from {node.module} import {a.name}" for a in node.names if not hasattr(mod, a.name)]
    for name in DOCS:                               # inline references such as `Target.handshake()`
        for span in re.findall(r"`([^`\n]+)`", doc(name)):
            m = re.match(r"([A-Za-z_]\w*)((?:\.[A-Za-z_]\w*)*)(?:\(|$)", span)
            if m and m.group(1) in names:
                obj = names[m.group(1)]
                for attr in filter(None, m.group(2).split(".")):
                    obj = getattr(obj, attr, None)
                if obj is None:
                    wrong.append(f"{name}: `{span}`")
    assert not wrong, wrong


def test_readme_layout_lists_every_module():
    block = re.search(r"```\nhum/\n(.*?)```", doc("README.md"), re.S).group(1)
    assert set(re.findall(r"^\s+(\w+\.py)\b", block, re.M)) == {p.name for p in CODE} - {"__init__.py"}


def test_spec_names_every_message_and_signature_label():
    spec = doc("SPEC.md")
    assert [m.name for m in Msg if f"| {m.value} | {m.name}" not in spec] == []
    labels = {label for p in CODE for label in re.findall(r'sig_input\(b"([^"]+)"', p.read_text())}
    assert labels and [label for label in labels if f"`{label}`" not in spec] == []


# ------------------------------------------------------------------ comments
def test_docstrings_stay_short():
    long = []
    for p in CODE:
        for node in ast.walk(ast.parse(p.read_text())):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                lines = len((ast.get_docstring(node) or "").splitlines())
                if lines > (10 if isinstance(node, ast.Module) else 4):
                    long.append(f"hum/{p.name}: {getattr(node, 'name', 'module')} ({lines} lines)")
    assert not long, "say less and point to SPEC: " + ", ".join(long)


def test_no_personal_contact_details_in_docs():
    assert not [n for n in DOCS if re.search(r"[\w.+-]+@[\w-]+\.[a-z]{2,}", doc(n))]
