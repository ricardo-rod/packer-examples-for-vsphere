from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build.sh"


def invoke(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(BUILD), *arguments],
        cwd=ROOT,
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
