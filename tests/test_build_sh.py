from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build.sh"


def invoke(
    *arguments: str, input_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(BUILD), *arguments],
        cwd=ROOT,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("arguments", "accepted", "rejected"),
    [
        (
            ("--os", "Linux", "--dist", "invalid"),
            "Selected OS",
            "Unsupported distribution",
        ),
        (
            ("--os", "Linux", "--dist", "Debian", "--version", "invalid"),
            "Selected distribution",
            "Unsupported version",
        ),
        (
            (
                "--os",
                "Windows",
                "--dist",
                "Windows Server",
                "--version",
                "2025",
                "--edition",
                "invalid",
            ),
            "Selected version",
            "Unsupported edition",
        ),
    ],
)
def test_exact_cli_selections_advance_to_the_next_validation(
    arguments: tuple[str, ...], accepted: str, rejected: str
) -> None:
    result = invoke(*arguments)

    assert result.returncode == 1
    assert accepted in result.stdout
    assert rejected in result.stdout


@pytest.mark.parametrize(
    ("arguments", "rejection", "not_selected"),
    [
        (("--os", "Linux Windows"), "Unsupported OS", "Selected OS"),
        (
            ("--os", "Linux", "--dist", "AlmaLinux OS CentOS Stream"),
            "Unsupported distribution",
            "Selected distribution",
        ),
        (
            ("--os", "Linux", "--dist", "Debian", "--version", "13 12"),
            "Unsupported version",
            "Selected version",
        ),
        (
            (
                "--os",
                "Windows",
                "--dist",
                "Windows Server",
                "--version",
                "2025",
                "--edition",
                "Standard Datacenter",
            ),
            "Unsupported edition",
            "Selected edition",
        ),
    ],
)
def test_concatenated_cli_selections_are_rejected(
    arguments: tuple[str, ...], rejection: str, not_selected: str
) -> None:
    result = invoke(*arguments)

    assert result.returncode == 1
    assert rejection in result.stdout
    assert not_selected not in result.stdout


def test_os_menu_preserves_output_records_with_spaces_and_globs(tmp_path: Path) -> None:
    project = json.loads((ROOT / "project.json").read_text())
    project["os"].append({"name": "Test OS *"})
    project_path = tmp_path / "project.json"
    project_path.write_text(json.dumps(project))

    result = invoke("--json", str(project_path), input_text="q\n")

    assert result.returncode == 0
    assert re.search(r"^3: Test OS \*$", result.stdout, re.MULTILINE)


def test_distribution_menu_preserves_sorted_glob_record(tmp_path: Path) -> None:
    project = json.loads((ROOT / "project.json").read_text())
    linux = next(item for item in project["os"] if item["name"] == "Linux")
    glob_distribution = dict(linux["distributions"][0])
    glob_distribution["description"] = "*"
    linux["distributions"].append(glob_distribution)
    project_path = tmp_path / "project.json"
    project_path.write_text(json.dumps(project))

    result = invoke("--json", str(project_path), "--os", "Linux", input_text="q\n")

    assert result.returncode == 0
    assert re.search(r"^1: \*$", result.stdout, re.MULTILINE)
    assert not re.search(r"^\d+: build\.sh$", result.stdout, re.MULTILINE)


def test_cli_values_are_not_interpreted_as_printf_formats() -> None:
    result = invoke("--os", "%s%n")

    assert result.returncode == 1
    assert "Unsupported OS" in result.stdout
    assert "%s%n" in result.stdout


def test_title_padding_uses_project_and_branch_lengths() -> None:
    result = invoke(input_text="q\n")
    project = json.loads((ROOT / "project.json").read_text())["project"]
    branch = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    title = f"{project['name']} {project['version']} (Branch: {branch})"
    padding = abs(int((80 - len(title)) / 2))

    assert f"\x1b[34m{' ' * padding}{title}\x1b[0m\n" in result.stdout


def test_ubuntu_version_is_transformed_for_the_build_path() -> None:
    result = invoke(
        "--os",
        "Linux",
        "--dist",
        "Ubuntu Server",
        "--version",
        "24.04",
        input_text="q\n",
    )

    assert result.returncode == 0
    assert "Build a Ubuntu Server 24-04-LTS virtual machine image" in result.stdout
