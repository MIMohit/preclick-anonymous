"""The detector must be blind to the reference plane, the ledger and the witness."""
import ast
import builtins
import io
import os
import shutil
from pathlib import Path

import pytest

import pc2.correlate
from pc2.correlate import detect, detect_trial
from pc2.common.schema import Observation

CORR_DIR = Path(pc2.correlate.__file__).resolve().parent
FORBIDDEN_TOKENS = ("ledger.json", "witness.json", "ref_events", "reference/", "reference\\")
FILE_FUNCS = {"open", "join", "Path", "load_jsonl", "glob", "listdir", "scandir", "exists",
              "isfile", "isdir", "walk", "read_text", "read_bytes", "iglob"}


def _call_name(f):
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def _modules():
    return sorted(CORR_DIR.glob("*.py"))


@pytest.mark.parametrize("path", _modules(), ids=lambda p: p.name)
def test_static_no_reference_access(path):
    tree = ast.parse(path.read_text(), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert not a.name.startswith("pc2.observe.reference"), (path, a.name)
                assert a.name != "pc2.observe", (path, "import pc2.observe wholesale")
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("pc2.observe.reference"), (path, mod)
            if mod == "pc2.observe" or (node.level and mod.startswith("observe")):
                assert all(a.name != "reference" for a in node.names), (path, mod)
            assert not mod.startswith("pc2.observe"), (path, "detector must not depend on observe")
        if isinstance(node, ast.Call) and _call_name(node.func) in FILE_FUNCS:
            for arg in list(node.args) + [k.value for k in node.keywords]:
                for c in ast.walk(arg):
                    if isinstance(c, ast.Constant) and isinstance(c.value, str):
                        low = c.value.lower()
                        assert not any(t in low for t in FORBIDDEN_TOKENS), \
                            (path.name, node.lineno, c.value)
                        assert low != "reference", (path.name, node.lineno)


def _forbidden(p):
    p = os.fspath(p) if not isinstance(p, int) else ""
    parts = os.path.normpath(os.path.abspath(p)).split(os.sep)
    return os.path.basename(p) in ("ledger.json", "witness.json") or "reference" in parts


@pytest.fixture
def open_guard(monkeypatch):
    seen = []
    real_open, real_io_open, real_os_open = builtins.open, io.open, os.open

    def chk(p):
        seen.append(p)
        if _forbidden(p):
            raise AssertionError(f"detector opened scorer-only file {p}")

    def g_open(file, *a, **k):
        chk(file)
        return real_open(file, *a, **k)

    def g_io_open(file, *a, **k):
        chk(file)
        return real_io_open(file, *a, **k)

    def g_os_open(path, *a, **k):
        chk(path)
        return real_os_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", g_open)
    monkeypatch.setattr(io, "open", g_io_open)
    monkeypatch.setattr(os, "open", g_os_open)
    return seen


@pytest.mark.parametrize("binding", ["fingerprint", "phash", "time", "name"])
def test_runtime_open_hook(synthetic_trials, open_guard, binding):
    for td in synthetic_trials[:4]:
        detect_trial(td, write=False, binding=binding)
    assert open_guard, "hook saw no file access at all (hook not effective?)"


def test_output_independent_of_scorer_files(synthetic_trials, tmp_path):
    """Deleting reference/, ledger.json and witness.json must not change detector output."""
    for td in synthetic_trials[:4]:
        cp = tmp_path / os.path.basename(td)
        shutil.copytree(td, cp)
        a = detect_trial(td, write=False, binding="phash")
        shutil.rmtree(cp / "reference")
        os.remove(cp / "ledger.json")
        os.remove(cp / "witness.json")
        (cp / "spec.json").write_text("{}")  # the detector must not need the spec either
        b = detect_trial(str(cp), write=False, binding="phash")
        strip = lambda evs: [(e.item, e.stage, e.t_boot_ns, e.sources, e.p, e.label) for e in evs]
        assert strip(a) == strip(b)


def test_artifact_path_into_reference_is_refused(tmp_path):
    (tmp_path / "reference").mkdir()
    f = tmp_path / "reference" / "x.jpg"
    f.write_bytes(b"\xff\xd8")
    o = Observation(obs_id="o1", source="fs_private", stage="DELIVERED", clock_domain="BOOTTIME",
                    t_raw_ns=1, artifact_path="reference/x.jpg")
    with pytest.raises(PermissionError):
        detect([o], {"realtime_ns": 0, "boot_ns": 0}, None, base_dir=str(tmp_path))
