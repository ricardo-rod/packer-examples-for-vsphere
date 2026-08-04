from __future__ import annotations

import os
import secrets
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SET_ENVVARS = ROOT / "set-envvars.sh"

REDACTED_VARIABLES = (
    "PKR_VAR_vsphere_password",
    "PKR_VAR_communicator_proxy_password",
    "PKR_VAR_build_password",
    "PKR_VAR_build_password_encrypted",
    "PKR_VAR_build_key",
    "PKR_VAR_ansible_key",
    "PKR_VAR_rhsm_activation_key",
    "PKR_VAR_scc_code",
)


class SecretCanary(str):
    def __repr__(self) -> str:
        return "<redacted canary>"


def assert_secret_absent(stream: str, secret: str) -> None:
    if secret in stream:
        raise AssertionError("A secret value appeared in captured script output")


def test_zsh_sourcing_fails_fast_with_bash_workflow() -> None:
    zsh = shutil.which("zsh")
    if zsh is None:
        pytest.skip("zsh is not available")

    environment = {
        key: value for key, value in os.environ.items() if key != "BASH_VERSION"
    }
    result = subprocess.run(
        [zsh, "-c", f'. "{SET_ENVVARS}"'],
        cwd=ROOT,
        env=environment,
        text=True,
        capture_output=True,
        check=False,
        timeout=3,
    )

    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "must be sourced from Bash" in output
    assert "then run the build in that same Bash shell" in output
    assert "read: -p: no coprocess" not in output
    assert "Invalid input" not in output


def test_diagnostics_redact_all_secret_values(tmp_path: Path) -> None:
    secret_path = tmp_path / "vsphere-password"
    try:
        descriptor = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as secret_file:
            secret_file.write(secrets.token_urlsafe(48))

        file_stat = secret_path.stat()
        assert stat.S_ISREG(file_stat.st_mode)
        assert stat.S_IMODE(file_stat.st_mode) == 0o600
        canary = SecretCanary(secret_path.read_text())

        answers = [
            "n",  # Packer logging
            "vcenter.example.test",
            "packer@example.test",
            canary,
            "n",  # vSphere TLS verification
            "datacenter",
            "cluster",
            "esxi.example.test",
            "datastore",
            "network",
            "folder",
            "resource-pool",
            "false",
            "content-library",
            "iso-datastore",
            "19",
            "true",
            "true",
            "false",
            "true",
            "true",
            "false",
            "false",
            "true",
            "true",
            "http",
            "127.0.0.1",
            "8000",
            "8099",
            "20m",
            "5s",
            "15m",
            "y",  # SOCKS proxy
            "proxy.example.test",
            "1080",
            "proxy-user",
            canary,
            "build-user",
            canary,
            canary,
            canary,
            "ansible",
            canary,
            canary,
            "organization",
            "subscriber@example.test",
            canary,
            "false",
            "y",  # Display diagnostics
        ]
        result = subprocess.run(
            [str(SET_ENVVARS)],
            input="\n".join(answers) + "\n",
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
    finally:
        secret_path.unlink(missing_ok=True)

    assert not secret_path.exists()
    assert_secret_absent(result.stdout, canary)
    assert_secret_absent(result.stderr, canary)
    assert result.returncode == 0
    for variable in REDACTED_VARIABLES:
        assert f"- {variable}: [REDACTED]" in result.stdout
