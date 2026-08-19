from __future__ import annotations

import errno
import os
import pty
import select
import signal
import stat
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/configure-rhel-env"
ORGANIZATION = "  organization #= raw  "
ACTIVATION_KEY = " activation #=$() ' raw \" value "


@dataclass
class RunningScript:
    pid: int
    master_fd: int
    stdout_fd: int
    stderr_fd: int
    transcript: bytearray


def destination(home: Path) -> Path:
    return home / ".config/packer/rhel.env"


def spawn(
    home: Path, arguments: tuple[str, ...] = (), extra_env: dict[str, str] | None = None
) -> RunningScript:
    stdout_read, stdout_write = os.pipe()
    stderr_read, stderr_write = os.pipe()
    pid, master_fd = pty.fork()
    if pid == 0:
        os.close(stdout_read)
        os.close(stderr_read)
        os.dup2(stdout_write, 1)
        os.dup2(stderr_write, 2)
        os.close(stdout_write)
        os.close(stderr_write)
        environment = {"HOME": str(home), "LC_ALL": "C", "PATH": "/usr/bin:/bin"}
        if extra_env:
            environment.update(extra_env)
        os.chdir(ROOT)
        os.execve(SCRIPT, [str(SCRIPT), *arguments], environment)
        raise AssertionError("execve returned")
    os.close(stdout_write)
    os.close(stderr_write)
    return RunningScript(pid, master_fd, stdout_read, stderr_read, bytearray())


def wait_prompt(process: RunningScript, prompt: bytes) -> None:
    deadline = time.monotonic() + 5
    while prompt not in process.transcript and time.monotonic() < deadline:
        readable, _, _ = select.select([process.master_fd], [], [], 0.1)
        if readable:
            process.transcript.extend(os.read(process.master_fd, 4096))
    assert prompt in process.transcript


def answer(process: RunningScript, prompt: bytes, value: bytes) -> None:
    wait_prompt(process, prompt)
    os.write(process.master_fd, value + b"\n")


def read_all(descriptor: int) -> bytes:
    chunks = []
    while chunk := os.read(descriptor, 4096):
        chunks.append(chunk)
    os.close(descriptor)
    return b"".join(chunks)


def finish(process: RunningScript) -> tuple[int, bytes, bytes, bytes]:
    deadline = time.monotonic() + 5
    while True:
        waited, status = os.waitpid(process.pid, os.WNOHANG)
        if waited:
            break
        if time.monotonic() >= deadline:
            os.killpg(process.pid, signal.SIGKILL)
            os.waitpid(process.pid, 0)
            raise AssertionError("configurator timed out")
        time.sleep(0.01)
    try:
        while chunk := os.read(process.master_fd, 4096):
            process.transcript.extend(chunk)
    except OSError as error:
        if error.errno != errno.EIO:
            raise
    os.close(process.master_fd)
    return (
        os.waitstatus_to_exitcode(status),
        read_all(process.stdout_fd),
        read_all(process.stderr_fd),
        bytes(process.transcript),
    )


def create(
    home: Path,
    organization: bytes = ORGANIZATION.encode(),
    key: bytes = ACTIVATION_KEY.encode(),
    extra_env: dict[str, str] | None = None,
):
    process = spawn(home, extra_env=extra_env)
    answer(process, b"RHSM organization: ", organization)
    answer(process, b"RHSM activation key: ", key)
    return finish(process)


def assert_no_leak(result: tuple[int, bytes, bytes, bytes], *values: str) -> None:
    output = b"".join(result[1:])
    for value in values:
        assert value.encode() not in output


def test_creation_is_fixed_secure_raw_and_ignores_ambient_credentials(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    result = create(
        home,
        extra_env={
            "PKR_VAR_rhsm_activation_key": "ambient-activation",
            "PKR_VAR_rhsm_organization": "ambient-organization",
        },
    )

    assert result[0] == 0
    assert result[1] == b""
    assert destination(home).read_bytes() == (
        b"PKR_VAR_rhsm_activation_key="
        + ACTIVATION_KEY.encode()
        + b"\nPKR_VAR_rhsm_organization="
        + ORGANIZATION.encode()
        + b"\n"
    )
    assert stat.S_IMODE(destination(home).stat().st_mode) == 0o600
    assert stat.S_IMODE(destination(home).parent.stat().st_mode) == 0o700
    assert os.access(SCRIPT, os.X_OK)
    assert_no_leak(result, ACTIVATION_KEY)
    assert b"ambient-activation" not in destination(home).read_bytes()
    assert b"ambient-organization" not in destination(home).read_bytes()


def test_replacement_decline_and_interruption_preserve_original(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    path = destination(home)
    path.parent.mkdir(parents=True, mode=0o700)
    path.write_bytes(b"original\n")
    path.chmod(0o600)

    declined = spawn(home)
    answer(declined, b"Type yes to replace it [no]: ", b"")
    assert finish(declined)[0] != 0
    assert path.read_bytes() == b"original\n"

    interrupted = spawn(home)
    answer(interrupted, b"Type yes to replace it [no]: ", b"yes")
    answer(interrupted, b"RHSM organization: ", ORGANIZATION.encode())
    deadline = time.monotonic() + 5
    while not list(path.parent.glob(".rhel.env.tmp.*")):
        assert time.monotonic() < deadline
        time.sleep(0.01)
    os.killpg(interrupted.pid, signal.SIGINT)
    result = finish(interrupted)
    assert result[0] != 0
    assert path.read_bytes() == b"original\n"
    assert list(path.parent.glob(".rhel.env.tmp.*")) == []
    assert_no_leak(result, ACTIVATION_KEY)


def test_readline_all_editing_keys_and_hidden_activation_key(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    process = spawn(home)
    left, right, up, down = b"\x1b[D", b"\x1b[C", b"\x1b[A", b"\x1b[B"
    answer(
        process,
        b"RHSM organization: ",
        b"org-fixXd" + left * 2 + b"\x1b[3~" + b"e" + right + up + down,
    )
    typed_key = "key-fixxed"
    answer(
        process,
        b"RHSM activation key: ",
        typed_key.encode() + up + down + left * 2 + b"\x7f" + right * 2,
    )
    result = finish(process)

    assert result[0] == 0
    assert destination(home).read_bytes() == (
        b"PKR_VAR_rhsm_activation_key=key-fixed\nPKR_VAR_rhsm_organization=org-fixed\n"
    )
    assert_no_leak(result, typed_key, "key-fixed")


@pytest.mark.parametrize("kind", ["argument", "symlink", "hardlink", "parent-mode"])
def test_rejects_path_and_key_injection_or_unsafe_destination(
    tmp_path: Path, kind: str
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    path = destination(home)
    if kind == "argument":
        result = finish(spawn(home, ("/tmp/attacker.env", "ATTACKER_KEY")))
        assert result[0] == 2
        assert not path.exists()
        return
    path.parent.mkdir(parents=True, mode=0o700)
    target = tmp_path / "target"
    target.write_bytes(b"original\n")
    target.chmod(0o600)
    if kind == "symlink":
        path.symlink_to(target)
    elif kind == "hardlink":
        os.link(target, path)
    else:
        path.parent.parent.chmod(0o770)
    result = finish(spawn(home))
    assert result[0] != 0
    assert target.read_bytes() == b"original\n"


def test_malicious_path_cannot_intercept_secret(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    malicious = tmp_path / "bin"
    malicious.mkdir()
    marker = tmp_path / "ran"
    helper = malicious / "stat"
    helper.write_text(f"#!/bin/sh\nprintf ran > {marker}\nexit 99\n")
    helper.chmod(0o700)

    process = spawn(home, extra_env={"PATH": str(malicious)})
    answer(process, b"RHSM organization: ", ORGANIZATION.encode())
    answer(process, b"RHSM activation key: ", ACTIVATION_KEY.encode())
    result = finish(process)

    assert result[0] == 0
    assert not marker.exists()
    assert_no_leak(result, ACTIVATION_KEY)
