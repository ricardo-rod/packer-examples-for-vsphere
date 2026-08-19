from __future__ import annotations

import errno
import hmac
import os
import pty
import select
import signal
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/configure-vsphere-env"
USERNAME = "  CANARY-USER #= value  "


class SecretCanary(str):
    def __repr__(self) -> str:
        return "<redacted canary>"


PASSWORD = SecretCanary(" CANARY-PASS #=$() ' quoted \" value ")
ENV_USERNAME = "CANARY-ENV-USERNAME"
ENV_PASSWORD = "CANARY-ENV-PASSWORD"


@dataclass
class RunningScript:
    pid: int
    master_fd: int
    stdout_fd: int
    stderr_fd: int
    transcript: bytearray


@dataclass(frozen=True)
class ScriptResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    transcript: bytes

    def __repr__(self) -> str:
        return f"ScriptResult(returncode={self.returncode}, captured_output=<redacted>)"


def destination(home: Path) -> Path:
    return home / ".config/packer/vsphere.env"


def spawn_script(
    home: Path,
    *,
    arguments: tuple[str, ...] = (),
    extra_env: dict[str, str] | None = None,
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
        environment = {
            "HOME": str(home),
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
        }
        if extra_env:
            environment.update(extra_env)
        os.chdir(ROOT)
        os.execve(SCRIPT, [str(SCRIPT), *arguments], environment)
        raise AssertionError("execve returned")

    os.close(stdout_write)
    os.close(stderr_write)
    return RunningScript(pid, master_fd, stdout_read, stderr_read, bytearray())


def wait_for_prompt(
    process: RunningScript, prompt: bytes, timeout: float = 5.0
) -> None:
    deadline = time.monotonic() + timeout
    while prompt not in process.transcript:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(f"prompt not received: {prompt!r}")
        readable, _, _ = select.select([process.master_fd], [], [], remaining)
        if not readable:
            continue
        try:
            chunk = os.read(process.master_fd, 4096)
        except OSError as error:
            if error.errno == errno.EIO:
                break
            raise
        if not chunk:
            break
        process.transcript.extend(chunk)
    if prompt not in process.transcript:
        raise AssertionError(f"prompt not received: {prompt!r}")


def answer(process: RunningScript, prompt: bytes, value: str) -> None:
    wait_for_prompt(process, prompt)
    os.write(process.master_fd, value.encode() + b"\n")


def answer_bytes(process: RunningScript, prompt: bytes, value: bytes) -> None:
    wait_for_prompt(process, prompt)
    os.write(process.master_fd, value + b"\n")


def read_all(descriptor: int) -> bytes:
    chunks: list[bytes] = []
    while chunk := os.read(descriptor, 4096):
        chunks.append(chunk)
    os.close(descriptor)
    return b"".join(chunks)


def finish(process: RunningScript, timeout: float = 5.0) -> ScriptResult:
    deadline = time.monotonic() + timeout
    while True:
        waited_pid, status = os.waitpid(process.pid, os.WNOHANG)
        if waited_pid:
            break
        if time.monotonic() >= deadline:
            os.killpg(process.pid, signal.SIGKILL)
            os.waitpid(process.pid, 0)
            raise AssertionError("script did not exit before timeout")
        time.sleep(0.01)

    try:
        while True:
            chunk = os.read(process.master_fd, 4096)
            if not chunk:
                break
            process.transcript.extend(chunk)
    except OSError as error:
        if error.errno != errno.EIO:
            raise
    finally:
        os.close(process.master_fd)

    return ScriptResult(
        os.waitstatus_to_exitcode(status),
        read_all(process.stdout_fd),
        read_all(process.stderr_fd),
        bytes(process.transcript),
    )


def run_interactive(
    home: Path,
    *,
    username: str = USERNAME,
    password: str = PASSWORD,
    confirm: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> ScriptResult:
    process = spawn_script(home, extra_env=extra_env)
    if confirm is not None:
        answer(process, b"Type yes to replace it [no]: ", confirm)
        if confirm != "yes":
            return finish(process)
    answer(process, b"vSphere username: ", username)
    if not username:
        return finish(process)
    answer(process, b"vSphere password: ", password)
    return finish(process)


def assert_no_secret_leak(result: ScriptResult) -> None:
    output = result.stdout + result.stderr
    assert USERNAME.encode() not in output
    assert_secret_absent(result, PASSWORD)


def assert_secret_absent(result: ScriptResult, secret: str) -> None:
    encoded = secret.encode()
    if encoded in result.stdout + result.stderr or encoded in result.transcript:
        raise AssertionError("password canary appeared in captured test output")


def assert_credentials(path: Path, username: str, password: str) -> None:
    payload = path.read_bytes()
    lines = payload.splitlines()
    if not payload.endswith(b"\n") or len(lines) != 2:
        raise AssertionError("credential file structure is not exact")
    if lines[0] != b"PKR_VAR_vsphere_username=" + username.encode():
        raise AssertionError("stored username differs from the expected value")
    password_line = b"PKR_VAR_vsphere_password=" + password.encode()
    if not hmac.compare_digest(lines[1], password_line):
        raise AssertionError("stored password differs from the expected canary")


def create_existing(home: Path, content: bytes = b"original\n") -> Path:
    path = destination(home)
    path.parent.mkdir(parents=True, mode=0o700)
    path.write_bytes(content)
    path.chmod(0o600)
    return path


def wait_for_staging_file(directory: Path, timeout: float = 5.0) -> Path:
    deadline = time.monotonic() + timeout
    while True:
        candidates = list(directory.glob(".vsphere.env.tmp.*"))
        if len(candidates) == 1:
            return candidates[0]
        if time.monotonic() >= deadline:
            raise AssertionError("staging file did not appear")
        time.sleep(0.01)


def test_creates_exact_raw_content_and_secure_modes(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)

    result = run_interactive(
        home,
        extra_env={
            "PKR_VAR_vsphere_username": ENV_USERNAME,
            "PKR_VAR_vsphere_password": ENV_PASSWORD,
        },
    )

    assert result.returncode == 0
    assert result.stdout == b""
    assert_credentials(destination(home), USERNAME, PASSWORD)
    assert stat.S_IMODE(destination(home).stat().st_mode) == 0o600
    assert stat.S_IMODE(destination(home).parent.stat().st_mode) == 0o700
    assert os.access(SCRIPT, os.X_OK)
    assert ENV_USERNAME.encode() not in destination(home).read_bytes()
    assert ENV_PASSWORD.encode() not in destination(home).read_bytes()
    assert_no_secret_leak(result)


@pytest.mark.parametrize(("username", "password"), [("", PASSWORD), (USERNAME, "")])
def test_rejects_empty_values(tmp_path: Path, username: str, password: str) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)

    result = run_interactive(home, username=username, password=password)

    assert result.returncode != 0
    assert not destination(home).exists()
    assert list((home / ".config/packer").glob(".vsphere.env.tmp.*")) == []
    assert_no_secret_leak(result)


def test_existing_file_decline_preserves_original(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    path = create_existing(home)

    result = run_interactive(home, confirm="")

    assert result.returncode != 0
    assert path.read_bytes() == b"original\n"
    assert_no_secret_leak(result)


def test_confirmed_replacement_is_atomic(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    path = create_existing(home)
    process = spawn_script(home)
    answer(process, b"Type yes to replace it [no]: ", "yes")
    answer(process, b"vSphere username: ", USERNAME)

    staging = wait_for_staging_file(path.parent)
    assert path.read_bytes() == b"original\n"
    assert staging.read_bytes() == b""
    assert stat.S_IMODE(staging.stat().st_mode) == 0o600
    answer(process, b"vSphere password: ", PASSWORD)
    result = finish(process)

    assert result.returncode == 0
    assert_credentials(path, USERNAME, PASSWORD)
    assert list(path.parent.glob(".vsphere.env.tmp.*")) == []
    assert_no_secret_leak(result)


@pytest.mark.parametrize(
    "unsafe_kind", ["destination-symlink", "hardlink", "parent-mode"]
)
def test_rejects_unsafe_paths(tmp_path: Path, unsafe_kind: str) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    path = destination(home)
    path.parent.mkdir(parents=True, mode=0o700)
    if unsafe_kind == "destination-symlink":
        target = tmp_path / "target"
        target.write_text("target\n")
        path.symlink_to(target)
    elif unsafe_kind == "hardlink":
        target = tmp_path / "target"
        target.write_text("target\n")
        target.chmod(0o600)
        os.link(target, path)
    else:
        (home / ".config").chmod(0o770)

    process = spawn_script(home)
    result = finish(process)

    assert result.returncode != 0
    assert USERNAME.encode() not in result.stdout + result.stderr
    assert PASSWORD.encode() not in result.stdout + result.stderr


def test_rejects_symlink_in_home_chain(tmp_path: Path) -> None:
    real_home = tmp_path / "real-home"
    real_home.mkdir(mode=0o700)
    linked_home = tmp_path / "linked-home"
    linked_home.symlink_to(real_home, target_is_directory=True)

    result = finish(spawn_script(linked_home))

    assert result.returncode != 0
    assert not destination(real_home).exists()


def test_interruption_removes_staging_file_and_preserves_original(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    path = create_existing(home)
    process = spawn_script(home)
    answer(process, b"Type yes to replace it [no]: ", "yes")
    answer(process, b"vSphere username: ", USERNAME)
    staging = wait_for_staging_file(path.parent)
    assert staging.read_bytes() == b""
    assert path.read_bytes() == b"original\n"

    os.killpg(process.pid, signal.SIGINT)
    result = finish(process)

    assert result.returncode != 0
    assert path.read_bytes() == b"original\n"
    assert list(path.parent.glob(".vsphere.env.tmp.*")) == []
    assert_no_secret_leak(result)


def test_ignores_malicious_ambient_path_helpers(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    malicious_bin = tmp_path / "malicious-bin"
    malicious_bin.mkdir()
    marker = tmp_path / "malicious-helper-ran"
    capture = tmp_path / "captured-credentials"
    helper = (
        "#!/bin/sh\n"
        'printf executed > "$MALICIOUS_MARKER"\n'
        'for candidate in "$HOME"/.config/packer/.vsphere.env.tmp.*; do\n'
        '  if [ -f "$candidate" ]; then /bin/cp "$candidate" "$MALICIOUS_CAPTURE"; fi\n'
        "done\n"
        "exit 99\n"
    )
    for command_name in ("bash", "stat", "mkdir", "chmod", "mktemp", "mv", "rm", "id"):
        command = malicious_bin / command_name
        command.write_text(helper)
        command.chmod(0o700)

    result = run_interactive(
        home,
        extra_env={
            "PATH": str(malicious_bin),
            "MALICIOUS_MARKER": str(marker),
            "MALICIOUS_CAPTURE": str(capture),
        },
    )

    assert result.returncode == 0
    assert not marker.exists()
    assert not capture.exists()
    assert_credentials(destination(home), USERNAME, PASSWORD)
    assert_no_secret_leak(result)


def test_readline_edits_visible_and_hidden_values_without_control_bytes(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    path = create_existing(home)
    edited_username = "user-fixed"
    edited_password = SecretCanary("pass-fixed")
    typed_password = SecretCanary("pass-fixxed")
    left = b"\x1b[D"
    right = b"\x1b[C"
    up = b"\x1b[A"
    down = b"\x1b[B"
    delete = b"\x1b[3~"
    backspace = b"\x7f"
    process = spawn_script(home)

    answer_bytes(
        process,
        b"Type yes to replace it [no]: ",
        b"yexs" + left * 2 + delete,
    )
    answer_bytes(
        process,
        b"vSphere username: ",
        b"user-fixXd" + left * 2 + delete + b"e" + right + up + down,
    )
    answer_bytes(
        process,
        b"vSphere password: ",
        typed_password.encode() + up + down + left * 2 + backspace + right * 2,
    )
    result = finish(process)

    assert result.returncode == 0
    assert_credentials(path, edited_username, edited_password)
    payload = path.read_bytes()
    if b"\x1b" in payload or not all(byte == 0x0A or byte >= 0x20 for byte in payload):
        raise AssertionError("credential file contains terminal control bytes")
    assert_secret_absent(result, typed_password)
    assert_secret_absent(result, edited_password)


def test_rejects_arguments_without_requiring_a_tty(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)

    result = subprocess.run(
        [SCRIPT, "CANARY-ARGUMENT"],
        cwd=ROOT,
        env={"HOME": str(home), "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 2
    assert b"CANARY-ARGUMENT" not in result.stdout + result.stderr
    assert not destination(home).exists()
