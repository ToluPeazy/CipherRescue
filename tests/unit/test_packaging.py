"""
Unit tests — packaging metadata (audit P-01, P-02).
"""

from __future__ import annotations

import tomllib
from importlib.metadata import entry_points
from pathlib import Path

from click.testing import CliRunner

ROOT = Path(__file__).resolve().parents[2]


def _pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text())


def test_console_script_target_imports() -> None:
    target = _pyproject()["project"]["scripts"]["cipherrescue"]
    module, _, attr = target.partition(":")
    mod = __import__(module, fromlist=[attr])
    main = getattr(mod, attr)
    result = CliRunner().invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "FDE recovery framework" in result.output


def test_installed_entry_point_loads() -> None:
    (ep,) = entry_points(group="console_scripts", name="cipherrescue")
    assert callable(ep.load())


def test_licence_metadata_is_apache() -> None:
    project = _pyproject()["project"]
    licence_classifiers = [c for c in project["classifiers"] if "License" in c]
    assert licence_classifiers == ["License :: OSI Approved :: Apache Software License"]
    assert "Apache License" in (ROOT / "LICENSE").read_text()[:200]


def test_project_urls_have_no_placeholders() -> None:
    urls = _pyproject()["project"]["urls"].values()
    assert all("YOUR_USERNAME" not in u for u in urls)
