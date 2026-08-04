from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ANSIBLE_CONFIG = ROOT / "ansible/ansible.cfg"


@pytest.mark.parametrize(
    ("playbook", "extra_vars"),
    [
        (
            "linux-playbook.yml",
            "build_username=build ansible_username=ansible enable_cloudinit=true",
        ),
        ("windows-playbook.yml", "build_username=build"),
    ],
)
def test_playbook_syntax_with_repository_config(playbook: str, extra_vars: str) -> None:
    executable = shutil.which("ansible-playbook")
    assert executable is not None
    environment = {**os.environ, "ANSIBLE_CONFIG": str(ANSIBLE_CONFIG)}
    result = subprocess.run(
        [
            executable,
            "--syntax-check",
            "--inventory",
            "localhost,",
            "--extra-vars",
            extra_vars,
            str(ROOT / "ansible" / playbook),
        ],
        cwd=ROOT,
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
