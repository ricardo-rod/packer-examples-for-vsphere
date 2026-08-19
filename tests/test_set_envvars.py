from __future__ import annotations

import os
import secrets
import select
import shutil
import stat
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SET_ENVVARS = ROOT / "set-envvars.sh"
SET_ENVVARS_HARNESS = ROOT / "tests/run-set-envvars-harness"

REDACTED_VARIABLES = (
    "PKR_VAR_vsphere_password",
    "PKR_VAR_communicator_proxy_password",
    "PKR_VAR_build_password",
    "PKR_VAR_build_password_encrypted",
    "PKR_VAR_build_key",
    "PKR_VAR_ansible_key",
    "PKR_VAR_rhsm_activation_key",
    "PKR_VAR_rhsm_organization",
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


def test_first_prompt_supports_cursor_editing() -> None:
    master_fd, slave_fd = os.openpty()
    output = bytearray()
    process = subprocess.Popen(
        [str(SET_ENVVARS)],
        cwd=ROOT,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        start_new_session=True,
    )
    os.close(slave_fd)

    def read_until(expected: bytes, timeout: float = 3) -> None:
        deadline = time.monotonic() + timeout
        while expected not in output:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            readable, _, _ = select.select([master_fd], [], [], remaining)
            if not readable:
                break
            output.extend(os.read(master_fd, 4096))

        assert expected in output, output.decode(errors="replace")

    try:
        read_until(b"Enable logging for Packer? (y/n): ")
        os.write(master_fd, b"xn\x1b[D\x7f\n")
        read_until(b"Enter the FQDN of your vCenter Server instance: ")
        assert b"Invalid input" not in output
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=1)
        os.close(master_fd)


def test_direct_harness_verifies_all_exports_without_emitting_values() -> None:
    result = subprocess.run(
        [SET_ENVVARS_HARNESS],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
    )

    assert result.returncode == 0
    assert result.stdout == "PASS: verified 48 exported variable names.\n"
    assert result.stderr == ""


def test_direct_harness_fails_when_expected_export_is_absent(
    tmp_path: Path,
) -> None:
    source = SET_ENVVARS.read_text()
    source_without_export = source.replace(
        'export PKR_VAR_vsphere_endpoint="${vsphere_endpoint}"',
        'PKR_VAR_vsphere_endpoint="${vsphere_endpoint}"',
        1,
    )
    assert source_without_export != source

    questionnaire = tmp_path / "set-envvars.sh"
    questionnaire.write_text(source_without_export)
    result = subprocess.run(
        [SET_ENVVARS_HARNESS, questionnaire],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
    )

    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == "FAIL: expected environment export verification failed.\n"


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
            canary,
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
