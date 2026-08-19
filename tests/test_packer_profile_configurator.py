from __future__ import annotations

import base64
import copy
import importlib.util
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONFIGURE = ROOT / "scripts/packer-profile-configure"
IMPLEMENTATION = ROOT / "scripts/lib/packer_profile_configurator.py"
EXAMPLE = ROOT / "packer-profile.example.yaml"
IMAGES_EXAMPLE = ROOT / "packer-images.example.yaml"
EXPECTED_IMAGE_IDS = {
    "linux-almalinux-10",
    "linux-almalinux-8",
    "linux-almalinux-9",
    "linux-centos-10",
    "linux-centos-9",
    "linux-debian-11",
    "linux-debian-12",
    "linux-debian-13",
    "linux-fedora-43",
    "linux-oracle-10",
    "linux-oracle-8",
    "linux-oracle-9",
    "linux-photon-4",
    "linux-photon-5",
    "linux-rhel-10",
    "linux-rhel-8",
    "linux-rhel-9",
    "linux-rocky-10",
    "linux-rocky-8",
    "linux-rocky-9",
    "linux-sles-15",
    "linux-ubuntu-22-04-lts",
    "linux-ubuntu-24-04-lts",
    "windows-desktop-11",
    "windows-server-2019",
    "windows-server-2022",
    "windows-server-2025",
}

spec = importlib.util.spec_from_file_location(
    "packer_profile_configurator", IMPLEMENTATION
)
assert spec is not None and spec.loader is not None
configurator = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = configurator
spec.loader.exec_module(configurator)


def ssh_field(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def public_key(algorithm: str, *fields: bytes, comment: str = "") -> str:
    blob = ssh_field(algorithm.encode()) + b"".join(
        ssh_field(field) for field in fields
    )
    value = f"{algorithm} {base64.b64encode(blob).decode()}"
    return f"{value} {comment}" if comment else value


SUPPORTED_PUBLIC_KEYS = {
    "ssh-ed25519": public_key(
        "ssh-ed25519", bytes(range(1, 33)), comment="profile@example.invalid"
    ),
    "ssh-rsa": public_key(
        "ssh-rsa",
        b"\x01\x00\x01",
        b"\x00\x80" + b"\x01" * 255,
        comment="deterministic-rsa",
    ),
    "ecdsa-sha2-nistp256": public_key(
        "ecdsa-sha2-nistp256", b"nistp256", b"\x04" + b"\x01" * 64
    ),
    "ecdsa-sha2-nistp384": public_key(
        "ecdsa-sha2-nistp384", b"nistp384", b"\x04" + b"\x02" * 96
    ),
    "ecdsa-sha2-nistp521": public_key(
        "ecdsa-sha2-nistp521", b"nistp521", b"\x04" + b"\x03" * 132
    ),
    "sk-ssh-ed25519@openssh.com": public_key(
        "sk-ssh-ed25519@openssh.com", bytes(range(32)), b"ssh:profile-test"
    ),
}
PUBLIC_KEY = SUPPORTED_PUBLIC_KEYS["ssh-ed25519"]
VALUES = {
    "vsphere_endpoint": "vc.example.com",
    "vsphere_datacenter": "dc01",
    "vsphere_cluster": "cluster01",
    "vsphere_datastore": "datastore01",
    "vsphere_network": "network01",
    "vsphere_folder": "templates",
    "common_iso_datastore": "iso-datastore",
    "build_key": PUBLIC_KEY,
    "ansible_key": PUBLIC_KEY,
}
PROMPT_QUESTIONS = {
    "vsphere_endpoint": "Enter the FQDN of your vCenter Server instance",
    "vsphere_insecure_connection": "Allow vSphere TLS connections without certificate verification",
    "vsphere_datacenter": "Enter the vSphere datacenter name",
    "vsphere_cluster": "Enter the vSphere cluster name",
    "vsphere_host": "Enter the ESXi host FQDN or IP",
    "vsphere_datastore": "Enter the datastore name for virtual machines",
    "vsphere_network": "Enter the network name",
    "vsphere_folder": "Enter the folder name",
    "vsphere_resource_pool": "Enter the resource pool name",
    "vsphere_set_host_for_datastore_uploads": "Set the selected host for datastore uploads",
    "common_vm_version": "Enter the virtual hardware version",
    "common_tools_upgrade_policy": "Upgrade VMware Tools on guest power cycle",
    "common_remove_cdrom": "Remove CD-ROM devices after the build",
    "common_template_conversion": "Convert the completed virtual machine to a template",
    "common_content_library_enabled": "Export the completed image to a vSphere Content Library",
    "common_content_library": "Enter the content library name",
    "common_content_library_ovf": "Export an OVF item to the content library",
    "common_content_library_destroy": "Destroy the source virtual machine after content library export",
    "common_content_library_skip_export": "Skip exporting files before content library import",
    "common_ovf_export_enabled": "Export the completed image to the local filesystem",
    "common_ovf_export_overwrite": "Overwrite an existing local OVF export",
    "common_ovf_export_image_files": "Include virtual disk image files in the local OVF export",
    "common_iso_content_library_enabled": "Load installation media from a vSphere Content Library",
    "common_iso_content_library": "Enter the ISO content library name",
    "common_iso_datastore": "Enter the datastore name for .iso files",
    "common_data_source": "Set the provisioning datasource",
    "common_http_ip": "Enter the optional HTTP server bind address",
    "common_http_port_min": "Enter the starting HTTP port",
    "common_http_port_max": "Enter the ending HTTP port",
    "common_ip_wait_timeout": "Enter the IP wait timeout",
    "common_ip_settle_timeout": "Enter the IP address settle timeout",
    "common_shutdown_timeout": "Enter the virtual machine shutdown timeout",
    "common_hcp_packer_registry_enabled": "Publish build metadata to HCP Packer Registry",
    "build_username": "Enter the username for the build account",
    "build_key": "Enter the PUBLIC SSH key for the build account",
    "ansible_username": "Enter the username for the Ansible account",
    "ansible_key": "Enter the PUBLIC SSH key for the Ansible account",
    "communicator_proxy_host": "Enter the FQDN/IP of the proxy",
    "communicator_proxy_port": "Enter the port for the proxy",
}


def profile_dir(tmp_path: Path) -> Path:
    path = tmp_path / "shared"
    path.mkdir(mode=0o750)
    path.chmod(0o750)
    return path


def sample_values(**overrides: object) -> dict[str, object]:
    values = {
        field.name: VALUES.get(field.name, field.default)
        for field in configurator.FIELDS
    }
    values.update(overrides)
    return values


def inject_rollback_fsync_failure(
    monkeypatch: pytest.MonkeyPatch, context: object
) -> list[int]:
    real_fsync = configurator.os.fsync
    parent_fsync_calls: list[int] = []

    def fail_rollback_fsync(descriptor: int) -> None:
        if descriptor == context.parent_fd:
            parent_fsync_calls.append(descriptor)
            if len(parent_fsync_calls) == 2:
                raise OSError("injected rollback fsync failure")
        real_fsync(descriptor)

    monkeypatch.setattr(
        configurator,
        "verify_exchange_result",
        lambda *_args: (_ for _ in ()).throw(
            configurator.ProfileError("injected verification failure")
        ),
    )
    monkeypatch.setattr(configurator.os, "fsync", fail_rollback_fsync)
    return parent_fsync_calls


def artifact_names(path: Path) -> tuple[str, ...]:
    prefix = f"{configurator.ARTIFACT_PREFIX}.{path.name}."
    return tuple(
        sorted(
            entry.name
            for entry in path.parent.iterdir()
            if entry.name.startswith(prefix)
        )
    )


def response_for(field: object, overrides: dict[str, bytes] | None = None) -> bytes:
    if overrides and field.name in overrides:
        return overrides[field.name]
    value = VALUES.get(field.name)
    if value is None or value == field.default:
        return b"\n"
    return str(value).encode() + b"\n"


def read_until(
    descriptor: int, output: bytearray, expected: bytes, deadline: float
) -> None:
    while expected not in output and time.monotonic() < deadline:
        readable, _, _ = select.select([descriptor], [], [], 0.05)
        if not readable:
            continue
        try:
            output.extend(os.read(descriptor, 4096))
        except OSError:
            break
    assert expected in output, output.decode(errors="replace")


def fork_pty_command(command: list[str]) -> tuple[int, int, list[object]]:
    gate_reader, gate_writer = os.pipe()
    pid, descriptor = pty.fork()
    if pid == 0:
        os.close(gate_writer)
        os.read(gate_reader, 1)
        os.close(gate_reader)
        os.chdir(ROOT)
        os.execvp(command[0], command)
    os.close(gate_reader)
    terminal_flags = termios.tcgetattr(descriptor)
    os.write(gate_writer, b"1")
    os.close(gate_writer)
    return pid, descriptor, terminal_flags


def reap_pty(
    pid: int,
    descriptor: int,
    output: bytearray,
    terminal_flags: list[object],
) -> tuple[int, str, bool]:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        child, status = os.waitpid(pid, os.WNOHANG)
        readable, _, _ = select.select([descriptor], [], [], 0.02)
        if readable:
            try:
                output.extend(os.read(descriptor, 4096))
            except OSError:
                pass
        if child == pid:
            return (
                os.waitstatus_to_exitcode(status),
                output.decode(errors="replace"),
                termios.tcgetattr(descriptor) == terminal_flags,
            )
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    raise AssertionError("configurator PTY timed out")


def run_interactive(
    path: Path,
    overrides: dict[str, bytes] | None = None,
    *,
    cancel_at: str | None = None,
    stop_after: str | None = None,
    confirmation: bytes = b"y\n",
    confirmation_signal: signal.Signals | None = None,
    xtrace: bool = False,
) -> tuple[int, str, bool]:
    command = ["bash", "-x", str(CONFIGURE)] if xtrace else [str(CONFIGURE)]
    existing: dict[str, object] = {}
    if (path / configurator.GENERATION_MARKER).exists():
        context = configurator.acquire_profile(path)
        try:
            existing, _complete = configurator.load_profile(
                context.target_fd, require_complete=True
            )
        finally:
            configurator.close_profile(context)
    pid, descriptor, terminal_flags = fork_pty_command(
        [*command, "--profile-dir", str(path)]
    )
    output = bytearray()
    try:
        deadline = time.monotonic() + 10
        for field in configurator.FIELDS:
            status = "required" if field.required else "optional"
            current = existing.get(field.name, field.default)
            expected = (
                f"{PROMPT_QUESTIONS[field.name]} ({field.name}) [{status}]: {current}"
            ).encode()
            read_until(descriptor, output, expected, deadline)
            if cancel_at == field.name:
                os.kill(pid, signal.SIGINT)
                break
            response = response_for(field, overrides)
            os.write(descriptor, response)
            if response == b"\x04" or stop_after == field.name:
                break
        else:
            read_until(
                descriptor,
                output,
                b"Write this profile? [y/N]: ",
                deadline,
            )
            if confirmation_signal is not None:
                os.killpg(pid, confirmation_signal)
            else:
                os.write(descriptor, confirmation)
        return reap_pty(pid, descriptor, output, terminal_flags)
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass


def invoke(path: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(CONFIGURE), "--profile-dir", str(path), *arguments],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )


def generated(path: Path) -> dict[str, str]:
    return {name: (path / name).read_text() for name in configurator.FILENAMES}


def custom_storage_hcl() -> str:
    return (
        "# operator-managed storage layout\n"
        'vm_disk_device = "nvme0n1"\n'
        "vm_disk_use_swap = false\n"
        "vm_disk_partitions = [\n"
        "  {\n"
        '    name = "root"\n'
        "    size = -1\n"
        '    format = { label = "ROOTFS", fstype = "xfs" }\n'
        '    mount = { path = "/", options = "noatime" }\n'
        '    volume_group = ""\n'
        "  },\n"
        "]\n"
    )


class FakeCFunction:
    def __init__(self, action: object) -> None:
        self.action = action
        self.argtypes: object = None
        self.restype: object = None

    def __call__(self, *arguments: object) -> object:
        return self.action(*arguments)


class FakeResourceState:
    def __init__(self, stdin_fd: int, stdout_fd: int) -> None:
        self.terminal_flags = [1, 2, 3, 0x1234, 5, 6, [b"a", b"b"]]
        self.current_terminal_flags = copy.deepcopy(self.terminal_flags)
        self.identities = {stdin_fd: "stdin", stdout_fd: "stdout"}
        self.original_identities = dict(self.identities)
        self.owned_fds: set[int] = set()
        self.next_fd = 10
        self.dup2_calls: list[tuple[int, int]] = []
        self.termios_restore_fails = False

    def open(self, *_arguments: object) -> int:
        descriptor = self.next_fd
        self.next_fd += 1
        self.owned_fds.add(descriptor)
        self.identities[descriptor] = "tty"
        return descriptor

    def dup(self, descriptor: int) -> int:
        duplicate = self.next_fd
        self.next_fd += 1
        self.owned_fds.add(duplicate)
        self.identities[duplicate] = self.identities[descriptor]
        return duplicate

    def dup2(self, source: int, destination: int) -> int:
        self.dup2_calls.append((source, destination))
        self.identities[destination] = self.identities[source]
        return destination

    def close(self, descriptor: int) -> None:
        if descriptor not in self.owned_fds:
            raise AssertionError(f"descriptor closed twice: {descriptor}")
        self.owned_fds.remove(descriptor)
        del self.identities[descriptor]

    def tcgetattr(self, _descriptor: int) -> list[object]:
        return copy.deepcopy(self.current_terminal_flags)

    def tcsetattr(self, _descriptor: int, _when: int, flags: list[object]) -> None:
        if self.termios_restore_fails:
            raise OSError("injected terminal restoration failure")
        self.current_terminal_flags = copy.deepcopy(flags)


class FakeReadline:
    def __init__(self, resources: FakeResourceState, failure: str) -> None:
        self.resources = resources
        self.failure = failure
        self.callback: object | None = None
        self.remove_calls = 0
        self.globals = {
            "rl_catch_signals": SimpleNamespace(value=7),
            "rl_num_chars_to_read": SimpleNamespace(value=8),
        }
        self.rl_insert_text = FakeCFunction(self.insert_text)
        self.rl_redisplay = FakeCFunction(self.redisplay)
        self.rl_callback_read_char = FakeCFunction(self.read_char)
        self.rl_callback_handler_remove = FakeCFunction(self.remove)
        self.rl_callback_handler_install = FakeCFunction(self.install)

    def install(self, _prompt: bytes, callback: object) -> None:
        self.resources.current_terminal_flags[3] = 0
        if self.failure == "install":
            raise OSError("injected install failure")
        self.callback = callback

    def insert_text(self, _initial: bytes) -> int:
        if self.failure == "insert":
            raise OSError("injected insert failure")
        return 0

    def redisplay(self) -> None:
        if self.failure == "redisplay":
            raise OSError("injected redisplay failure")

    def read_char(self) -> None:
        if self.failure == "read_char":
            raise OSError("injected read failure")
        assert self.callback is not None
        self.callback(123)

    def remove(self) -> None:
        self.remove_calls += 1


class FakeStandardLibrary:
    def __init__(self) -> None:
        self.freed: list[int] = []
        self.free = FakeCFunction(self.free_pointer)

    def free_pointer(self, pointer: int) -> None:
        self.freed.append(pointer)


def exercise_editor_failure(
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> tuple[FakeResourceState, FakeReadline, FakeStandardLibrary, str]:
    stdin_fd = 0
    stdout_fd = 1
    resources = FakeResourceState(stdin_fd, stdout_fd)
    readline = FakeReadline(resources, failure)
    standard_library = FakeStandardLibrary()

    def load_library(name: str | None) -> object:
        if name is not None and failure == "load":
            raise OSError("injected load failure")
        if name is not None and failure == "symbol":
            return SimpleNamespace()
        return standard_library if name is None else readline

    class FakeCInt:
        @staticmethod
        def in_dll(library: FakeReadline, name: str) -> object:
            if failure == "global":
                raise ValueError("injected global lookup failure")
            return library.globals[name]

    def callback_type(*_arguments: object) -> object:
        return lambda function: function

    def string_at(_pointer: int) -> bytes:
        if failure == "string_at":
            raise KeyboardInterrupt("injected callback copy failure")
        return b"typed-value"

    resources.termios_restore_fails = failure == "termios_restore"
    monkeypatch.setattr(configurator, "standard_input_fd", lambda: stdin_fd)
    monkeypatch.setattr(configurator, "standard_output_fd", lambda: stdout_fd)
    monkeypatch.setattr(configurator, "flush_standard_output", lambda: None)
    monkeypatch.setattr(configurator, "OPEN_TTY", resources.open)
    monkeypatch.setattr(configurator, "DUP_FD", resources.dup)
    monkeypatch.setattr(configurator, "DUP2_FD", resources.dup2)
    monkeypatch.setattr(configurator, "CLOSE_FD", resources.close)
    monkeypatch.setattr(configurator, "GET_TERMINAL_ATTRIBUTES", resources.tcgetattr)
    monkeypatch.setattr(configurator, "SET_TERMINAL_ATTRIBUTES", resources.tcsetattr)
    monkeypatch.setattr(configurator, "FIND_LIBRARY", lambda _name: "fake")
    monkeypatch.setattr(configurator, "LOAD_LIBRARY", load_library)
    monkeypatch.setattr(configurator, "INTEGER_IN_LIBRARY", FakeCInt.in_dll)
    monkeypatch.setattr(configurator, "CALLBACK_FACTORY", callback_type)
    monkeypatch.setattr(configurator, "COPY_POINTER", string_at)
    monkeypatch.setattr(
        configurator, "WAIT_READABLE", lambda *_args: ([resources.next_fd], [], [])
    )

    with pytest.raises(configurator.ProfileError) as raised:
        configurator.read_visible_line("Visible prompt: ", "CANARY-VALUE")

    assert "CANARY-VALUE" not in str(raised.value)
    return resources, readline, standard_library, str(raised.value)


def assert_editor_resources_restored(resources: FakeResourceState) -> None:
    assert resources.owned_fds == set()
    assert resources.identities == resources.original_identities


def test_callback_copy_failure_is_bounded_and_frees_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = profile_dir(tmp_path)

    resources, readline, standard_library, message = exercise_editor_failure(
        monkeypatch, "string_at"
    )

    assert message == "terminal line editor failed"
    assert standard_library.freed == [123]
    assert readline.remove_calls == 1
    assert readline.globals["rl_catch_signals"].value == 7
    assert readline.globals["rl_num_chars_to_read"].value == 8
    assert resources.current_terminal_flags == resources.terminal_flags
    assert_editor_resources_restored(resources)
    assert list(path.iterdir()) == []
    assert artifact_names(path) == ()


@pytest.mark.parametrize("failure", ["load", "symbol", "global"])
def test_readline_setup_failure_leaks_no_resources(
    monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    resources, readline, standard_library, message = exercise_editor_failure(
        monkeypatch, failure
    )

    assert message in {
        "interactive mode requires GNU readline",
        "terminal line editor failed",
    }
    assert readline.remove_calls == 0
    assert standard_library.freed == []
    assert resources.dup2_calls == []
    assert resources.current_terminal_flags == resources.terminal_flags
    assert_editor_resources_restored(resources)


@pytest.mark.parametrize(
    ("failure", "expected_remove_calls"),
    [("install", 0), ("insert", 1), ("redisplay", 1), ("read_char", 1)],
)
def test_readline_operation_failure_restores_all_state(
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
    expected_remove_calls: int,
) -> None:
    resources, readline, standard_library, message = exercise_editor_failure(
        monkeypatch, failure
    )

    assert message == "terminal line editor failed"
    assert readline.remove_calls == expected_remove_calls
    assert standard_library.freed == []
    assert readline.globals["rl_catch_signals"].value == 7
    assert readline.globals["rl_num_chars_to_read"].value == 8
    assert resources.current_terminal_flags == resources.terminal_flags
    assert_editor_resources_restored(resources)


def test_termios_restore_failure_still_restores_stdio_and_closes_fds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resources, readline, standard_library, message = exercise_editor_failure(
        monkeypatch, "termios_restore"
    )

    assert message == "terminal restoration failed"
    assert readline.remove_calls == 1
    assert standard_library.freed == [123]
    assert readline.globals["rl_catch_signals"].value == 7
    assert readline.globals["rl_num_chars_to_read"].value == 8
    assert_editor_resources_restored(resources)


def test_create_is_canonical_secure_and_checkable(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)

    status, output, terminal_restored = run_interactive(path)

    assert status == 0
    assert terminal_restored
    assert output.endswith(f"Profile created: {path}\r\n")
    prompted_fields = configurator.FIELDS
    assert tuple(PROMPT_QUESTIONS) == tuple(field.name for field in prompted_fields)
    assert tuple(field.question for field in prompted_fields) == tuple(
        PROMPT_QUESTIONS.values()
    )
    assert configurator.FIELDS_BY_NAME["vsphere_insecure_connection"].question
    assert "(vsphere_insecure_connection)" in output
    assert (
        "Enter the FQDN of your vCenter Server instance (vsphere_endpoint) [required]: "
    ) in output
    assert (
        "Enter the virtual hardware version (common_vm_version) [required]: " in output
    )
    assert (
        "Enter the ISO content library name (common_iso_content_library) [optional]: "
    ) in output
    assert (
        "Enter the FQDN/IP of the proxy (communicator_proxy_host) [optional]: "
        in output
    )
    prompt_positions = [
        output.index(
            f"{PROMPT_QUESTIONS[field.name]} ({field.name}) "
            f"[{'required' if field.required else 'optional'}]:"
        )
        for field in prompted_fields
    ]
    assert prompt_positions == sorted(prompt_positions)
    assert f'build_key = "{PUBLIC_KEY}"' in output
    assert f'ansible_key = "{PUBLIC_KEY}"' in output
    assert "vsphere_insecure_connection = false" in output
    assert "communicator_proxy_host = <omitted>" in output
    review = output.index("Profile review:")
    confirmation = output.index("Write this profile? [y/N]:", review)
    review_text = output[review:confirmation]
    positions = [
        output.index(f"{field.name} =", review) for field in configurator.FIELDS
    ]
    assert positions == sorted(positions)
    assert not any(question in review_text for question in PROMPT_QUESTIONS.values())
    assert "Write this profile? [y/N]: y" in output
    files = generated(path)
    assert tuple(files) == configurator.FILENAMES
    storage = path / configurator.STORAGE_FILENAME
    assert storage.read_bytes() == configurator.storage_seed_payload()
    assert configurator.validate_storage_hcl(storage.read_text())
    assert (
        configurator.parse_owned_file(
            "vsphere.pkrvars.hcl", files["vsphere.pkrvars.hcl"]
        )["vsphere_insecure_connection"]
        is False
    )
    assert "password" not in "".join(files).lower()
    assert all(stat.S_IMODE((path / name).stat().st_mode) == 0o600 for name in files)
    assert stat.S_IMODE(storage.stat().st_mode) == 0o600
    result = invoke(path, "--check")
    assert result.returncode == 0
    assert result.stdout.splitlines() == [
        *(f"OK {name}" for name in configurator.FILENAMES),
        f"OK {configurator.STORAGE_FILENAME}",
        "OK profile",
    ]


def test_update_keeps_defaults_and_is_deterministic(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = generated(path)

    status, output, _ = run_interactive(
        path, {field.name: b"\n" for field in configurator.FIELDS}
    )

    assert status == 0
    assert "Profile updated" in output
    assert (
        f"Enter the PUBLIC SSH key for the build account "
        f"(build_key) [required]: {PUBLIC_KEY}" in output
    )
    assert (
        f"Enter the PUBLIC SSH key for the Ansible account "
        f"(ansible_key) [required]: {PUBLIC_KEY}" in output
    )
    assert generated(path) == before


def test_visible_readline_editing_and_existing_value_edit(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    overrides = {
        "vsphere_endpoint": b"c.example.coX\x1b[Hv\x1b[F\x7fm\n",
        "vsphere_datacenter": b"dxc01\x1b[H\x1b[C\x1b[3~\n",
        "vsphere_folder": "München 東京\n".encode(),
    }
    status, output, _ = run_interactive(path, overrides)
    assert status == 0
    assert "vc.example.com" in output
    assert "vsphere_endpoint" in (path / "vsphere.pkrvars.hcl").read_text()
    assert '"vc.example.com"' in (path / "vsphere.pkrvars.hcl").read_text()
    assert "vsphere_datacenter" in (path / "vsphere.pkrvars.hcl").read_text()
    assert '"dc01"' in (path / "vsphere.pkrvars.hcl").read_text()
    assert (
        configurator.parse_owned_file(
            "vsphere.pkrvars.hcl", (path / "vsphere.pkrvars.hcl").read_text()
        )["vsphere_folder"]
        == "München 東京"
    )

    keep = {field.name: b"\n" for field in configurator.FIELDS}
    keep["vsphere_endpoint"] = b"\x01\x0bnew-vc.example.com\n"
    status, output, _ = run_interactive(path, keep)
    assert status == 0
    assert (
        "Enter the FQDN of your vCenter Server instance (vsphere_endpoint) [required]: "
    ) in output
    assert 'vsphere_endpoint = "new-vc.example.com"' in output
    assert "new-vc.example.com" in (path / "vsphere.pkrvars.hcl").read_text()


@pytest.mark.parametrize("confirmation", [b"\n", b"n\n", b"no\n", b"maybe\n", b"\x04"])
def test_confirmation_cancellation_writes_nothing(
    tmp_path: Path, confirmation: bytes
) -> None:
    path = profile_dir(tmp_path)

    status, output, restored = run_interactive(path, confirmation=confirmation)

    assert status == 130
    assert restored
    assert "Profile review:" in output
    assert "packer profile cancelled:" in output
    assert "Profile created:" not in output
    assert list(path.iterdir()) == []
    assert artifact_names(path) == ()


def test_sigint_at_confirmation_preserves_existing_profile(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = {entry.name: entry.read_bytes() for entry in path.iterdir()}
    keep = {field.name: b"\n" for field in configurator.FIELDS}

    status, output, restored = run_interactive(
        path,
        keep,
        confirmation_signal=signal.SIGINT,
    )

    assert status == 130
    assert restored
    assert "Profile review:" in output
    assert "Profile updated:" not in output
    assert {entry.name: entry.read_bytes() for entry in path.iterdir()} == before
    assert artifact_names(path) == ()


def test_confirmation_yes_is_case_insensitive(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)

    status, output, _ = run_interactive(path, confirmation=b"YES\n")

    assert status == 0
    assert "Profile created:" in output


@pytest.mark.parametrize(
    "response",
    [b"\n", b"a" * (configurator.MAX_VALUE_LENGTH + 1)],
)
def test_validation_failure_restores_terminal_and_writes_nothing(
    tmp_path: Path, response: bytes
) -> None:
    path = profile_dir(tmp_path)

    status, output, restored = run_interactive(
        path,
        {"vsphere_endpoint": response},
        stop_after="vsphere_endpoint",
    )

    assert status == 2
    assert restored
    assert "packer profile failed:" in output
    assert list(path.iterdir()) == []
    assert artifact_names(path) == ()


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_interruption_restores_terminal_and_writes_nothing(
    tmp_path: Path, signum: signal.Signals
) -> None:
    path = profile_dir(tmp_path)
    command = [str(CONFIGURE), "--profile-dir", str(path)]
    pid, descriptor, terminal_flags = fork_pty_command(command)
    output = bytearray()
    try:
        read_until(
            descriptor,
            output,
            b"(vsphere_endpoint) [required]:",
            time.monotonic() + 5,
        )
        os.killpg(pid, signum)
        status, text, restored = reap_pty(pid, descriptor, output, terminal_flags)
        assert status == 130
        assert restored
        assert "cancelled" in text
        assert list(path.iterdir()) == []
    finally:
        os.close(descriptor)


def test_concurrent_invocation_is_refused(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    command = [str(CONFIGURE), "--profile-dir", str(path)]
    pid, descriptor, terminal_flags = fork_pty_command(command)
    output = bytearray()
    try:
        read_until(
            descriptor,
            output,
            b"(vsphere_endpoint) [required]:",
            time.monotonic() + 5,
        )
        blocked = invoke(path, "--check")
        assert blocked.returncode == 2
        assert "another profile configurator is active" in blocked.stderr
        os.killpg(pid, signal.SIGINT)
        assert reap_pty(pid, descriptor, output, terminal_flags)[0] == 130
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("failure_index", [0, 5, 8])
def test_file_stage_failure_preserves_complete_old_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_index: int
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = generated(path)
    context = configurator.acquire_profile(path)
    real_create = configurator.create_file
    calls = 0

    def fail_create(*args: object, **kwargs: object) -> None:
        nonlocal calls
        if calls == failure_index:
            raise OSError("injected file stage failure")
        calls += 1
        real_create(*args, **kwargs)

    monkeypatch.setattr(configurator, "create_file", fail_create)
    try:
        with pytest.raises(OSError, match="injected"):
            configurator.publish_profile(
                context, sample_values(vsphere_endpoint="new.example.com")
            )
    finally:
        configurator.close_profile(context)
    assert generated(path) == before
    assert artifact_names(path) == ()


@pytest.mark.parametrize("failure_index", [0, 5, 8])
def test_file_fsync_failure_preserves_complete_old_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_index: int
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = generated(path)
    context = configurator.acquire_profile(path)
    real_fsync = configurator.os.fsync
    calls = 0

    def fail_file_fsync(descriptor: int) -> None:
        nonlocal calls
        if stat.S_ISREG(os.fstat(descriptor).st_mode):
            if calls == failure_index:
                raise OSError("injected file fsync failure")
            calls += 1
        real_fsync(descriptor)

    monkeypatch.setattr(configurator.os, "fsync", fail_file_fsync)
    try:
        with pytest.raises(OSError, match="injected"):
            configurator.publish_profile(
                context, sample_values(vsphere_endpoint="new.example.com")
            )
    finally:
        configurator.close_profile(context)
    assert generated(path) == before
    assert artifact_names(path) == ()


@pytest.mark.parametrize("failure_index", [0, 5, 8])
def test_signal_during_file_stage_preserves_complete_old_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_index: int
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = generated(path)
    context = configurator.acquire_profile(path)
    real_create = configurator.create_file
    calls = 0

    def interrupt_create(*args: object, **kwargs: object) -> None:
        nonlocal calls
        if calls == failure_index:
            configurator.signal_handler(signal.SIGINT, None)
        calls += 1
        real_create(*args, **kwargs)

    monkeypatch.setattr(configurator, "create_file", interrupt_create)
    try:
        with pytest.raises(configurator.Cancelled):
            configurator.publish_profile(context, sample_values())
    finally:
        configurator.close_profile(context)
    assert generated(path) == before
    assert artifact_names(path) == ()


def test_exchange_failure_preserves_complete_old_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = generated(path)
    context = configurator.acquire_profile(path)
    monkeypatch.setattr(
        configurator,
        "rename_exchange",
        lambda *_args: (_ for _ in ()).throw(OSError("injected exchange failure")),
    )
    try:
        with pytest.raises(OSError, match="injected"):
            configurator.publish_profile(
                context, sample_values(vsphere_endpoint="new.example.com")
            )
    finally:
        configurator.close_profile(context)
    assert generated(path) == before
    assert artifact_names(path) == ()


def test_control_d_cancels_without_writing(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    status, output, restored = run_interactive(path, {"vsphere_endpoint": b"\x04"})
    assert status == 130
    assert restored
    assert "cancelled" in output
    assert list(path.iterdir()) == []


@pytest.mark.parametrize("hazard", ["symlink", "hardlink", "fifo", "mode"])
def test_check_rejects_unsafe_managed_targets(tmp_path: Path, hazard: str) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    target = path / "vsphere.pkrvars.hcl"
    if hazard == "symlink":
        target.unlink()
        target.symlink_to(path / "common.pkrvars.hcl")
    elif hazard == "hardlink":
        other = tmp_path / "other"
        other.write_text(target.read_text())
        other.chmod(0o600)
        target.unlink()
        os.link(other, target)
    elif hazard == "fifo":
        target.unlink()
        os.mkfifo(target, 0o600)
    else:
        target.chmod(0o644)

    result = invoke(path, "--check")

    assert result.returncode == 2
    assert result.stdout == ""
    assert "unsafe" in result.stderr


def test_unsafe_owner_is_rejected_without_privilege() -> None:
    metadata = SimpleNamespace(
        st_mode=stat.S_IFREG | 0o600, st_uid=os.getuid() + 1, st_nlink=1
    )
    with pytest.raises(configurator.ProfileError, match="ownership"):
        configurator.validate_target(metadata, "vsphere.pkrvars.hcl")


def test_profile_directory_accepts_checkout_filesystem_metadata_and_rejects_hazards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with tempfile.TemporaryDirectory(
        prefix=".profile-directory-test-", dir=ROOT
    ) as raw:
        path = Path(raw)
        path.chmod(0o750)
        metadata = path.stat()

        assert metadata.st_dev == ROOT.stat().st_dev
        assert metadata.st_uid == os.getuid()
        assert metadata.st_nlink >= 1
        assert stat.S_IMODE(metadata.st_mode) == 0o750
        assert list(path.iterdir()) == []
        configurator.validate_profile_directory(metadata)

        path.chmod(0o700)
        with pytest.raises(configurator.ProfileError, match="mode must be 0750"):
            configurator.validate_profile_directory(path.stat())
        path.chmod(0o750)

        regular_file = path / "regular"
        regular_file.touch(mode=0o750)
        with pytest.raises(configurator.ProfileError, match="must be a directory"):
            configurator.validate_profile_directory(regular_file.stat())

        monkeypatch.setattr(configurator.os, "getuid", lambda: metadata.st_uid + 1)
        with pytest.raises(
            configurator.ProfileError, match="owned by the current user"
        ):
            configurator.validate_profile_directory(path.stat())


def test_path_rejects_relative_traversal_symlink_and_writable_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(configurator.ProfileError, match="absolute"):
        configurator.acquire_profile(Path("relative"))
    with pytest.raises(configurator.ProfileError, match="traversal"):
        configurator.acquire_profile(Path("/tmp/../tmp"))

    target = profile_dir(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(configurator.ProfileError, match="symlink"):
        configurator.acquire_profile(link)

    parent = tmp_path / "unsafe"
    parent.mkdir(mode=0o770)
    parent.chmod(0o770)
    child = parent / "shared"
    child.mkdir(mode=0o750)
    with pytest.raises(configurator.ProfileError, match="writable directories"):
        configurator.acquire_profile(child)

    repository = tmp_path / "checkout"
    repository.mkdir(mode=0o750)
    inside = repository / "profile"
    inside.mkdir(mode=0o750)
    monkeypatch.setattr(configurator, "REPOSITORY_ROOT", repository)
    with pytest.raises(configurator.ProfileError, match="outside the repository"):
        configurator.acquire_profile(inside)


def test_absent_target_is_published_with_one_atomic_rename(tmp_path: Path) -> None:
    path = tmp_path / "shared"
    context = configurator.acquire_profile(path)
    try:
        assert context.target_identity is None
        assert configurator.publish_profile(context, sample_values())
    finally:
        configurator.close_profile(context)
    assert generated(path)["vsphere.pkrvars.hcl"].startswith(
        "# packer-profile-configurator"
    )
    assert stat.S_IMODE(path.stat().st_mode) == 0o750


def test_absent_target_appearing_at_commit_is_not_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "shared"
    context = configurator.acquire_profile(path)
    real_rename = configurator.rename_noreplace

    def race_target(parent_fd: int, first: str, second: str) -> None:
        os.mkdir(second, 0o750, dir_fd=parent_fd)
        os.chmod(second, 0o750, dir_fd=parent_fd)
        real_rename(parent_fd, first, second)

    monkeypatch.setattr(configurator, "rename_noreplace", race_target)
    try:
        with pytest.raises(OSError):
            configurator.publish_profile(context, sample_values())
    finally:
        configurator.close_profile(context)
    assert list(path.iterdir()) == []
    assert artifact_names(path) == ()


def test_generation_preserves_validated_per_image_file(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    per_image = path / "linux-ubuntu-24-04-lts.pkrvars.hcl"
    per_image.write_text("vm_cpu_count = 4\n")
    per_image.chmod(0o640)
    context = configurator.acquire_profile(path)
    try:
        assert configurator.publish_profile(
            context, sample_values(vsphere_endpoint="new.example.com")
        )
    finally:
        configurator.close_profile(context)
    assert per_image.read_text() == "vm_cpu_count = 4\n"
    assert stat.S_IMODE(per_image.stat().st_mode) == 0o640


def test_storage_legacy_empty_file_migrates_to_seed(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    storage = path / configurator.STORAGE_FILENAME
    storage.write_bytes(configurator.legacy_empty_storage_payload())
    storage.chmod(0o600)

    context = configurator.acquire_profile(path)
    try:
        assert configurator.publish_profile(context, sample_values())
    finally:
        configurator.close_profile(context)

    assert storage.read_bytes() == configurator.storage_seed_payload()


def test_storage_missing_during_update_is_reseeded(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    storage = path / configurator.STORAGE_FILENAME
    storage.unlink()

    context = configurator.acquire_profile(path)
    try:
        assert configurator.publish_profile(context, sample_values())
    finally:
        configurator.close_profile(context)

    assert storage.read_bytes() == configurator.storage_seed_payload()


def test_storage_custom_layout_is_preserved_byte_for_byte(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    storage = path / configurator.STORAGE_FILENAME
    custom = custom_storage_hcl().encode()
    storage.write_bytes(custom)
    storage.chmod(0o640)

    context = configurator.acquire_profile(path)
    try:
        assert configurator.publish_profile(
            context, sample_values(vsphere_endpoint="updated.example.com")
        )
    finally:
        configurator.close_profile(context)

    assert storage.read_bytes() == custom
    assert stat.S_IMODE(storage.stat().st_mode) == 0o640
    assert invoke(path, "--check").returncode == 0
    marker_before = (path / configurator.GENERATION_MARKER).read_bytes()
    tree_before = {
        entry.name: entry.read_bytes()
        for entry in path.iterdir()
        if entry.name != configurator.GENERATION_MARKER
    }

    context = configurator.acquire_profile(path)
    try:
        assert configurator.publish_profile(
            context, sample_values(vsphere_endpoint="updated.example.com")
        )
    finally:
        configurator.close_profile(context)

    assert {
        entry.name: entry.read_bytes()
        for entry in path.iterdir()
        if entry.name != configurator.GENERATION_MARKER
    } == tree_before
    assert (path / configurator.GENERATION_MARKER).read_bytes() != marker_before


@pytest.mark.parametrize("hazard", ["missing", "symlink", "hardlink", "mode"])
def test_storage_check_rejects_missing_or_unsafe_inode(
    tmp_path: Path, hazard: str
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    storage = path / configurator.STORAGE_FILENAME
    if hazard == "missing":
        storage.unlink()
    elif hazard == "symlink":
        storage.unlink()
        storage.symlink_to(path / "common.pkrvars.hcl")
    elif hazard == "hardlink":
        other = tmp_path / "storage-hardlink"
        storage.rename(other)
        os.link(other, storage)
    else:
        storage.chmod(0o660)

    result = invoke(path, "--check")

    assert result.returncode == 2
    assert result.stdout == ""
    assert "storage" in result.stderr or "unsafe" in result.stderr


def test_storage_foreign_owner_metadata_is_rejected() -> None:
    metadata = SimpleNamespace(
        st_mode=stat.S_IFREG | 0o600,
        st_uid=os.getuid() + 1,
        st_nlink=1,
        st_size=1,
    )
    with pytest.raises(configurator.ProfileError, match="ownership"):
        configurator.validate_passthrough_target(
            metadata, configurator.STORAGE_FILENAME
        )


@pytest.mark.parametrize(
    "content",
    [
        'locals { value = "x" }\n',
        'unknown_storage = "x"\n' + custom_storage_hcl(),
        custom_storage_hcl() + 'vm_disk_device = "sdb"\n',
        'vsphere_password = "secret"\n' + custom_storage_hcl(),
        custom_storage_hcl().replace('"nvme0n1"', 'file("device")'),
        custom_storage_hcl().replace('"nvme0n1"', '"${var.device}"'),
        custom_storage_hcl().replace(
            "vm_disk_use_swap = false", 'vm_disk_use_swap = "false"'
        ),
        custom_storage_hcl().replace('path = "/"', 'path = "/../root"'),
        custom_storage_hcl().replace(
            'volume_group = ""', 'volume_group = "", unknown = "x"'
        ),
    ],
)
def test_storage_hcl_rejects_malformed_unknown_secret_or_unsafe_content(
    content: str,
) -> None:
    with pytest.raises(configurator.ProfileError):
        configurator.validate_storage_hcl(content)


def test_invalid_storage_aborts_generation_without_tree_changes(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    storage = path / configurator.STORAGE_FILENAME
    storage.write_text('vm_disk_device = "sda"\n')
    storage.chmod(0o600)
    before = {entry.name: entry.read_bytes() for entry in path.iterdir()}
    context = configurator.acquire_profile(path)
    try:
        with pytest.raises(configurator.ProfileError, match="storage HCL"):
            configurator.publish_profile(
                context, sample_values(vsphere_endpoint="must-not-publish.example.com")
            )
    finally:
        configurator.close_profile(context)

    assert {entry.name: entry.read_bytes() for entry in path.iterdir()} == before
    assert artifact_names(path) == ()


def test_storage_copy_failure_preserves_complete_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = {entry.name: entry.read_bytes() for entry in path.iterdir()}
    real_copy = configurator.copy_passthrough

    def fail_storage(source_fd: int, staging_fd: int, filename: str) -> None:
        if filename == configurator.STORAGE_FILENAME:
            raise OSError("injected storage copy failure")
        real_copy(source_fd, staging_fd, filename)

    monkeypatch.setattr(configurator, "copy_passthrough", fail_storage)
    context = configurator.acquire_profile(path)
    try:
        with pytest.raises(OSError, match="storage copy"):
            configurator.publish_profile(context, sample_values())
    finally:
        configurator.close_profile(context)

    assert {entry.name: entry.read_bytes() for entry in path.iterdir()} == before
    assert artifact_names(path) == ()


def test_storage_default_is_packer_fmt_stable(tmp_path: Path) -> None:
    executable = shutil.which("packer")
    if executable is None:
        pytest.skip("Packer is not installed")
    target = tmp_path / configurator.STORAGE_FILENAME
    target.write_bytes(configurator.storage_seed_payload())
    before = target.read_bytes()

    checked = subprocess.run(
        [executable, "fmt", "-check", str(target)],
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert checked.returncode == 0, checked.stdout + checked.stderr
    formatted = subprocess.run(
        [executable, "fmt", str(target)],
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert formatted.returncode == 0, formatted.stdout + formatted.stderr
    assert target.read_bytes() == before


def test_restrictive_umask_cannot_change_generation_modes(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    context = configurator.acquire_profile(path)
    previous = os.umask(0o777)
    try:
        assert configurator.publish_profile(context, sample_values())
    finally:
        os.umask(previous)
        configurator.close_profile(context)
    assert stat.S_IMODE(path.stat().st_mode) == 0o750
    assert all(
        stat.S_IMODE((path / name).stat().st_mode) == 0o600
        for name in (
            *configurator.FILENAMES,
            configurator.STORAGE_FILENAME,
            configurator.GENERATION_MARKER,
        )
    )


def test_atomic_exchange_unavailable_fails_before_target_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = generated(path)
    context = configurator.acquire_profile(path)
    monkeypatch.setattr(
        configurator,
        "rename_exchange",
        lambda *_args: (_ for _ in ()).throw(
            configurator.ProfileError("atomic directory exchange is unavailable")
        ),
    )
    try:
        with pytest.raises(configurator.ProfileError, match="unavailable"):
            configurator.publish_profile(
                context, sample_values(vsphere_endpoint="new.example.com")
            )
    finally:
        configurator.close_profile(context)
    assert generated(path) == before
    assert artifact_names(path) == ()


@pytest.mark.parametrize(
    ("parent_fsync_call", "committed"),
    [(1, False), (2, True)],
)
def test_parent_fsync_failure_preserves_one_complete_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    parent_fsync_call: int,
    committed: bool,
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = generated(path)
    context = configurator.acquire_profile(path)
    real_fsync = configurator.os.fsync
    calls = 0

    def fail_parent_fsync(descriptor: int) -> None:
        nonlocal calls
        if descriptor == context.parent_fd:
            calls += 1
            if calls == parent_fsync_call:
                raise OSError("injected parent fsync failure")
        real_fsync(descriptor)

    monkeypatch.setattr(configurator.os, "fsync", fail_parent_fsync)
    error = configurator.PostCommitError if committed else OSError
    try:
        with pytest.raises(error):
            configurator.publish_profile(
                context, sample_values(vsphere_endpoint="new.example.com")
            )
    finally:
        configurator.close_profile(context)
    if committed:
        assert "new.example.com" in generated(path)["vsphere.pkrvars.hcl"]
    else:
        assert generated(path) == before
    assert artifact_names(path) == ()


def test_rollback_fsync_failure_reports_restored_but_not_durable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    update_root = tmp_path / "update"
    update_root.mkdir()
    path = profile_dir(update_root)
    assert run_interactive(path)[0] == 0
    before = generated(path)
    context = configurator.acquire_profile(path)
    old_identity = context.target_identity
    try:
        with monkeypatch.context() as publication:
            fsync_calls = inject_rollback_fsync_failure(publication, context)
            with pytest.raises(configurator.RollbackDurabilityError) as raised:
                configurator.publish_profile(
                    context, sample_values(vsphere_endpoint="new.example.com")
                )
        assert str(raised.value) == (
            "profile publication was rolled back, but rollback durability "
            "could not be confirmed"
        )
        assert not configurator.PUBLICATION_COMMITTED
        assert (
            configurator.PUBLICATION_STATE
            is configurator.PublicationState.ROLLED_BACK_NOT_DURABLE
        )
        assert old_identity is not None
        assert configurator.directory_identity(path.stat()) == old_identity
        assert generated(path) == before
        assert artifact_names(path) == ()
        assert len(fsync_calls) == 3
    finally:
        configurator.close_profile(context)

    create_root = tmp_path / "create"
    create_root.mkdir()
    path = create_root / "shared"
    context = configurator.acquire_profile(path)
    try:
        with monkeypatch.context() as publication:
            fsync_calls = inject_rollback_fsync_failure(publication, context)
            with pytest.raises(configurator.RollbackDurabilityError) as raised:
                configurator.publish_profile(context, sample_values())
        assert str(raised.value) == (
            "profile publication was rolled back, but rollback durability "
            "could not be confirmed"
        )
        assert not configurator.PUBLICATION_COMMITTED
        assert (
            configurator.PUBLICATION_STATE
            is configurator.PublicationState.ROLLED_BACK_NOT_DURABLE
        )
        assert not path.exists()
        assert artifact_names(path) == ()
        assert len(fsync_calls) == 3
    finally:
        configurator.close_profile(context)


def test_reverse_rename_failure_reports_uncertain_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    context = configurator.acquire_profile(path)
    real_exchange = configurator.rename_exchange
    exchange_calls = 0

    def fail_reverse_exchange(parent_fd: int, first: str, second: str) -> None:
        nonlocal exchange_calls
        exchange_calls += 1
        if exchange_calls == 2:
            raise OSError("injected reverse rename failure")
        real_exchange(parent_fd, first, second)

    monkeypatch.setattr(configurator, "rename_exchange", fail_reverse_exchange)
    monkeypatch.setattr(
        configurator,
        "verify_exchange_result",
        lambda *_args: (_ for _ in ()).throw(
            configurator.ProfileError("injected verification failure")
        ),
    )
    try:
        with pytest.raises(configurator.PostCommitError) as raised:
            configurator.publish_profile(
                context, sample_values(vsphere_endpoint="new.example.com")
            )
        assert "outcome is uncertain" in str(raised.value)
        assert "restored" not in str(raised.value)
        assert "committed" not in str(raised.value)
        assert not configurator.PUBLICATION_COMMITTED
        assert configurator.PUBLICATION_STATE is configurator.PublicationState.UNCERTAIN
    finally:
        configurator.close_profile(context)
    assert "new.example.com" in generated(path)["vsphere.pkrvars.hcl"]
    assert len(artifact_names(path)) == 1

    refreshed = configurator.acquire_profile(path)
    try:
        configurator.inspect_artifacts(refreshed)
    finally:
        configurator.close_profile(refreshed)


def test_successful_provisional_rollback_restores_old_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = generated(path)
    context = configurator.acquire_profile(path)
    monkeypatch.setattr(
        configurator,
        "verify_exchange_result",
        lambda *_args: (_ for _ in ()).throw(
            configurator.ProfileError("injected verification failure")
        ),
    )
    try:
        with pytest.raises(configurator.ProfileError, match="atomic publication"):
            configurator.publish_profile(
                context, sample_values(vsphere_endpoint="new.example.com")
            )
        assert not configurator.PUBLICATION_COMMITTED
        assert (
            configurator.PUBLICATION_STATE is configurator.PublicationState.ROLLED_BACK
        )
    finally:
        configurator.close_profile(context)
    assert generated(path) == before
    assert artifact_names(path) == ()


def test_staging_directory_fsync_failure_preserves_old_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    before = generated(path)
    context = configurator.acquire_profile(path)
    real_fsync = configurator.os.fsync

    def fail_staging_fsync(descriptor: int) -> None:
        metadata = os.fstat(descriptor)
        if descriptor != context.parent_fd and stat.S_ISDIR(metadata.st_mode):
            raise OSError("injected staging fsync failure")
        real_fsync(descriptor)

    monkeypatch.setattr(configurator.os, "fsync", fail_staging_fsync)
    try:
        with pytest.raises(OSError, match="staging"):
            configurator.publish_profile(
                context, sample_values(vsphere_endpoint="new.example.com")
            )
    finally:
        configurator.close_profile(context)
    assert generated(path) == before
    assert artifact_names(path) == ()


def test_signal_after_exchange_reports_committed_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    context = configurator.acquire_profile(path)

    def interrupt_verification(*_args: object) -> None:
        configurator.signal_handler(signal.SIGINT, None)

    monkeypatch.setattr(
        configurator, "verify_committed_generation", interrupt_verification
    )
    try:
        with pytest.raises(configurator.PostCommitError, match="committed"):
            configurator.publish_profile(
                context, sample_values(vsphere_endpoint="new.example.com")
            )
    finally:
        configurator.close_profile(context)
    assert "new.example.com" in generated(path)["vsphere.pkrvars.hcl"]
    assert artifact_names(path) == ()


def test_target_swap_before_exchange_is_rejected(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    context = configurator.acquire_profile(path)
    original = path.with_name("original")
    path.rename(original)
    path.mkdir(mode=0o750)
    path.chmod(0o750)
    try:
        with pytest.raises(configurator.ProfileError, match="changed before commit"):
            configurator.publish_profile(context, sample_values())
    finally:
        configurator.close_profile(context)
    assert generated(original)["vsphere.pkrvars.hcl"]
    assert list(path.iterdir()) == []
    assert artifact_names(path) == ()


def test_target_swap_inside_exchange_window_is_reported_uncertain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    context = configurator.acquire_profile(path)
    displaced = path.with_name("displaced")
    real_exchange = configurator.rename_exchange
    calls = 0

    def race_exchange(parent_fd: int, first: str, second: str) -> None:
        nonlocal calls
        if calls == 0:
            os.rename(
                second,
                displaced.name,
                src_dir_fd=parent_fd,
                dst_dir_fd=parent_fd,
            )
            os.mkdir(second, 0o750, dir_fd=parent_fd)
            os.chmod(second, 0o750, dir_fd=parent_fd)
        calls += 1
        real_exchange(parent_fd, first, second)

    monkeypatch.setattr(configurator, "rename_exchange", race_exchange)
    try:
        with pytest.raises(configurator.PostCommitError, match="outcome is uncertain"):
            configurator.publish_profile(context, sample_values())
        assert not configurator.PUBLICATION_COMMITTED
    finally:
        configurator.close_profile(context)
    assert list(path.iterdir()) == []
    assert generated(displaced)["vsphere.pkrvars.hcl"]
    assert len(artifact_names(path)) == 1

    refreshed = configurator.acquire_profile(path)
    try:
        with pytest.raises(
            configurator.ProfileError, match="incomplete profile generation"
        ):
            configurator.inspect_artifacts(refreshed)
    finally:
        configurator.close_profile(refreshed)


def test_parent_swap_before_exchange_is_rejected(tmp_path: Path) -> None:
    parent = tmp_path / "profiles"
    parent.mkdir(mode=0o750)
    path = parent / "shared"
    path.mkdir(mode=0o750)
    path.chmod(0o750)
    assert run_interactive(path)[0] == 0
    context = configurator.acquire_profile(path)
    moved = tmp_path / "profiles-old"
    parent.rename(moved)
    parent.mkdir(mode=0o750)
    parent.chmod(0o750)
    try:
        with pytest.raises(configurator.ProfileError, match="parent path changed"):
            configurator.publish_profile(context, sample_values())
    finally:
        configurator.close_profile(context)
    assert generated(moved / "shared")["vsphere.pkrvars.hcl"]
    assert artifact_names(moved / "shared") == ()


def test_parent_swap_inside_exchange_window_is_rolled_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / "profiles"
    parent.mkdir(mode=0o750)
    path = parent / "shared"
    path.mkdir(mode=0o750)
    path.chmod(0o750)
    assert run_interactive(path)[0] == 0
    context = configurator.acquire_profile(path)
    moved = tmp_path / "profiles-old"
    real_exchange = configurator.rename_exchange
    calls = 0

    def race_parent(parent_fd: int, first: str, second: str) -> None:
        nonlocal calls
        if calls == 0:
            parent.rename(moved)
            parent.mkdir(mode=0o750)
            parent.chmod(0o750)
        calls += 1
        real_exchange(parent_fd, first, second)

    monkeypatch.setattr(configurator, "rename_exchange", race_parent)
    try:
        with pytest.raises(configurator.ProfileError, match="atomic publication"):
            configurator.publish_profile(context, sample_values())
    finally:
        configurator.close_profile(context)
    assert generated(moved / "shared")["vsphere.pkrvars.hcl"]
    assert artifact_names(moved / "shared") == ()


def test_check_rejects_precommit_artifact_but_accepts_postcommit_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    context = configurator.acquire_profile(path)
    token = "a" * 32
    staging_name, identity = configurator.create_staging_generation(
        context, sample_values(), token
    )
    configurator.close_profile(context)
    rejected = invoke(path, "--check")
    assert rejected.returncode == 2
    assert "incomplete profile generation" in rejected.stderr

    context = configurator.acquire_profile(path)
    configurator.remove_generation(context.parent_fd, staging_name, identity)
    monkeypatch.setattr(configurator, "cleanup_old_generation", lambda *_args: False)
    try:
        assert not configurator.publish_profile(
            context, sample_values(vsphere_endpoint="new.example.com")
        )
    finally:
        configurator.close_profile(context)
    accepted = invoke(path, "--check")
    assert accepted.returncode == 0


def test_old_generation_cleanup_never_follows_symlinks(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    context = configurator.acquire_profile(path)
    artifact = f"{configurator.artifact_prefix(path.name, 'old')}{'b' * 32}"
    os.mkdir(artifact, 0o750, dir_fd=context.parent_fd)
    descriptor, metadata = configurator.open_directory_at(context.parent_fd, artifact)
    outside = tmp_path / "outside"
    outside.write_text("preserve")
    os.symlink(outside, "link", dir_fd=descriptor)
    os.close(descriptor)
    try:
        with pytest.raises(configurator.ProfileError, match="unsafe cleanup entry"):
            configurator.remove_generation(
                context.parent_fd,
                artifact,
                configurator.directory_identity(metadata),
            )
    finally:
        configurator.close_profile(context)
    assert outside.read_text() == "preserve"
    assert (tmp_path / artifact / "link").is_symlink()


@pytest.mark.parametrize(
    "value",
    [
        "unsafe\u007f",
        "unsafe\u0085",
        "unsafe\u200b",
        "unsafe\u202e",
        "unsafe\u2066",
        "unsafe\ue000",
        "unsafe\ufdd0",
        "unsafe\ufffe",
        "unsafe\u0378",
        "Cafe\u0301",
    ],
)
def test_unsafe_or_non_nfc_unicode_is_rejected(value: str) -> None:
    field = configurator.FIELDS_BY_NAME["vsphere_folder"]
    with pytest.raises(configurator.ProfileError, match="invalid value"):
        configurator.validate_value(field, value)


def test_nfc_international_printable_names_are_deterministic() -> None:
    value = "München 東京"
    field = configurator.FIELDS_BY_NAME["vsphere_folder"]
    assert configurator.validate_value(field, value) == value
    rendered = configurator.render_file(
        "vsphere.pkrvars.hcl", sample_values(vsphere_folder=value)
    )
    assert (
        configurator.parse_owned_file("vsphere.pkrvars.hcl", rendered)["vsphere_folder"]
        == value
    )


@pytest.mark.parametrize(
    "key", SUPPORTED_PUBLIC_KEYS.values(), ids=SUPPORTED_PUBLIC_KEYS
)
def test_structurally_valid_supported_public_keys_are_accepted(key: str) -> None:
    field = configurator.FIELDS_BY_NAME["build_key"]
    assert configurator.validate_value(field, key) == key


def malformed_public_keys() -> dict[str, str]:
    _algorithm, encoded, _comment = PUBLIC_KEY.split(" ", 2)
    ed25519_blob = base64.b64decode(encoded)
    return {
        "short-base64-body": "ssh-ed25519 AAAA",
        "invalid-base64-padding": "ssh-rsa A===",
        "noncanonical-base64": "ssh-ed25519 AB==",
        "truncated-after-algorithm": (
            f"ssh-ed25519 {base64.b64encode(ssh_field(b'ssh-ed25519')).decode()}"
        ),
        "trailing-wire-data": (
            f"ssh-ed25519 {base64.b64encode(ed25519_blob + b'x').decode()}"
        ),
        "text-wire-algorithm-mismatch": PUBLIC_KEY.replace(
            "ssh-ed25519 ", "ssh-rsa ", 1
        ),
        "unsupported-algorithm": public_key("ssh-dss", b"value"),
        "absurd-field-length": (
            "ssh-ed25519 "
            + base64.b64encode(
                ssh_field(b"ssh-ed25519") + struct.pack(">I", 1_000_000)
            ).decode()
        ),
        "wrong-ed25519-length": public_key("ssh-ed25519", bytes(range(31))),
        "rsa-noncanonical-exponent": public_key(
            "ssh-rsa", b"\x00\x03", b"\x00\x80" + b"\x01" * 255
        ),
        "rsa-negative-modulus": public_key("ssh-rsa", b"\x03", b"\x80" + b"\x01" * 255),
        "rsa-small-modulus": public_key("ssh-rsa", b"\x03", b"\x7f" * 128),
        "rsa-even-exponent": public_key(
            "ssh-rsa", b"\x04", b"\x00\x80" + b"\x01" * 255
        ),
        "ecdsa-curve-mismatch": public_key(
            "ecdsa-sha2-nistp256", b"nistp384", b"\x04" + b"\x01" * 64
        ),
        "ecdsa-compressed-point": public_key(
            "ecdsa-sha2-nistp256", b"nistp256", b"\x02" + b"\x01" * 64
        ),
        "ecdsa-wrong-point-length": public_key(
            "ecdsa-sha2-nistp384", b"nistp384", b"\x04" + b"\x01" * 64
        ),
        "sk-wrong-key-length": public_key(
            "sk-ssh-ed25519@openssh.com", bytes(range(31)), b"ssh:test"
        ),
        "sk-empty-application": public_key(
            "sk-ssh-ed25519@openssh.com", bytes(range(32)), b""
        ),
        "sk-invalid-application-encoding": public_key(
            "sk-ssh-ed25519@openssh.com", bytes(range(32)), b"\xff"
        ),
        "control-in-comment": f"{PUBLIC_KEY}\tunsafe",
        "multiple-lines": f"{PUBLIC_KEY}\nssh-ed25519 AAAA",
        "empty-comment": PUBLIC_KEY.rsplit(" ", 1)[0] + " ",
    }


@pytest.mark.parametrize(
    "key", malformed_public_keys().values(), ids=malformed_public_keys()
)
def test_malformed_public_keys_are_rejected(key: str) -> None:
    field = configurator.FIELDS_BY_NAME["build_key"]
    assert not configurator.valid_ssh_public_key(key)
    with pytest.raises(configurator.ProfileError):
        configurator.validate_value(field, key)


def test_file_and_value_size_limits_are_self_consistent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    field = configurator.FIELDS_BY_NAME["vsphere_folder"]
    maximum = "a" * configurator.MAX_VALUE_LENGTH
    assert configurator.validate_value(field, maximum) == maximum
    rendered = configurator.render_file(
        "vsphere.pkrvars.hcl", sample_values(vsphere_folder=maximum)
    )
    assert len(rendered.encode()) <= configurator.MAX_FILE_BYTES
    assert configurator.parse_owned_file("vsphere.pkrvars.hcl", rendered)
    monkeypatch.setattr(configurator, "MAX_FILE_BYTES", 128)
    with pytest.raises(configurator.ProfileError, match="too large"):
        configurator.render_file("vsphere.pkrvars.hcl", sample_values())


def yaml_input(
    tmp_path: Path, content: str | None = None, suffix: str = ".yaml"
) -> Path:
    target = tmp_path / f"profile{suffix}"
    target.write_text(EXAMPLE.read_text() if content is None else content)
    target.chmod(0o600)
    return target


def images_input(tmp_path: Path, content: str | None = None) -> Path:
    target = tmp_path / "images.yaml"
    target.write_text(IMAGES_EXAMPLE.read_text() if content is None else content)
    target.chmod(0o600)
    return target


def test_yaml_example_is_complete_safe_and_candidate_oriented(tmp_path: Path) -> None:
    path = yaml_input(tmp_path)
    values = configurator.load_yaml_values(path)

    assert len(configurator.FIELDS) == 39
    assert set(values) == set(configurator.FIELDS_BY_NAME)
    assert values["common_template_conversion"] is True
    assert values["common_content_library_enabled"] is False
    assert values["common_content_library"] == ""
    assert values["common_iso_content_library_enabled"] is False
    assert values["common_iso_content_library"] == ""
    assert "scc_email" not in EXAMPLE.read_text()
    assert all(name in EXAMPLE.read_text() for name in configurator.FIELDS_BY_NAME)


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda text: text + "vsphere_endpoint: duplicate.invalid\n", "duplicate"),
        (lambda text: text + "unknown_field: value\n", "unknown"),
        (
            lambda text: text.replace(
                'vsphere_endpoint: "vcenter.example.invalid"\n', ""
            ),
            "missing",
        ),
        (lambda text: text + "PKR_VAR_vsphere_password: value\n", "forbidden"),
        (lambda text: text + "scc_email: user@example.invalid\n", "forbidden"),
        (lambda text: text + "scc_code: registration-code\n", "forbidden"),
    ],
)
def test_yaml_rejects_key_schema_violations(
    tmp_path: Path, mutation: object, message: str
) -> None:
    path = yaml_input(tmp_path, mutation(EXAMPLE.read_text()))
    with pytest.raises(configurator.ProfileError, match=message):
        configurator.load_yaml_values(path)


def test_yaml_rejects_yml_permissions_links_types_and_encoding(tmp_path: Path) -> None:
    yml = yaml_input(tmp_path, suffix=".yml")
    with pytest.raises(configurator.ProfileError, match="end with .yaml"):
        configurator.load_yaml_values(yml)

    unsafe = yaml_input(tmp_path)
    unsafe.chmod(0o640)
    with pytest.raises(configurator.ProfileError, match="0600"):
        configurator.load_yaml_values(unsafe)
    unsafe.unlink()

    source = yaml_input(tmp_path)
    link = tmp_path / "link.yaml"
    link.symlink_to(source)
    with pytest.raises(configurator.ProfileError, match="symlink"):
        configurator.load_yaml_values(link)
    hardlink = tmp_path / "hardlink.yaml"
    os.link(source, hardlink)
    with pytest.raises(configurator.ProfileError, match="hardlinked"):
        configurator.load_yaml_values(source)
    hardlink.unlink()
    source.unlink()

    fifo = tmp_path / "fifo.yaml"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(configurator.ProfileError, match="regular"):
        configurator.load_yaml_values(fifo)

    socket_path = tmp_path / "socket.yaml"
    listener = socket.socket(socket.AF_UNIX)
    try:
        listener.bind(str(socket_path))
        with pytest.raises(configurator.ProfileError, match="regular"):
            configurator.load_yaml_values(socket_path)
    finally:
        listener.close()

    invalid = tmp_path / "invalid.yaml"
    invalid.write_bytes(b"\xff")
    invalid.chmod(0o600)
    with pytest.raises(configurator.ProfileError, match="UTF-8"):
        configurator.load_yaml_values(invalid)


def test_yaml_rejects_oversize_without_reading_unbounded_input(tmp_path: Path) -> None:
    path = tmp_path / "large.yaml"
    path.write_bytes(b"a" * (configurator.MAX_FILE_BYTES + 1))
    path.chmod(0o600)
    with pytest.raises(configurator.ProfileError, match="64 KiB"):
        configurator.load_yaml_values(path)


def test_yaml_rejects_excessive_nodes_and_unsafe_owner(tmp_path: Path) -> None:
    path = yaml_input(
        tmp_path,
        "\n".join(f"key_{index}: value" for index in range(130)) + "\n",
    )
    with pytest.raises(configurator.ProfileError, match="too complex"):
        configurator.load_yaml_values(path)
    metadata = SimpleNamespace(
        st_mode=stat.S_IFREG | 0o600,
        st_uid=os.getuid() + 1,
        st_nlink=1,
    )
    with pytest.raises(configurator.ProfileError, match="owned"):
        configurator.validate_yaml_target(metadata)


@pytest.mark.parametrize(
    "fragment",
    [
        "---\na: 1\n---\nb: 2\n",
        "a: &value text\nb: *value\n",
        "base: &base\n  a: 1\ncopy:\n  <<: *base\n",
        "a: !custom text\n",
        "a: [one, two]\n",
        "a:\n  nested: value\n",
    ],
)
def test_yaml_rejects_multidoc_anchors_aliases_merge_tags_and_nesting(
    tmp_path: Path, fragment: str
) -> None:
    path = yaml_input(tmp_path, fragment)
    with pytest.raises(configurator.ProfileError):
        configurator.load_yaml_values(path)


@pytest.mark.parametrize("trap", ["yes", "no", "on", "off", "2026-08-06"])
def test_yaml_implicit_typing_traps_remain_strings_and_fail_schema(
    tmp_path: Path, trap: str
) -> None:
    content = EXAMPLE.read_text().replace(
        "vsphere_insecure_connection: false",
        f"vsphere_insecure_connection: {trap}",
    )
    path = yaml_input(tmp_path, content)
    with pytest.raises(configurator.ProfileError, match="must be boolean"):
        configurator.load_yaml_values(path)


def test_yaml_scalar_limit_is_enforced(tmp_path: Path) -> None:
    content = EXAMPLE.read_text().replace(
        'vsphere_folder: "replace-template-folder"',
        f'vsphere_folder: "{"a" * (configurator.MAX_VALUE_LENGTH + 1)}"',
    )
    path = yaml_input(tmp_path, content)
    with pytest.raises(configurator.ProfileError, match="invalid value"):
        configurator.load_yaml_values(path)


def test_yaml_allows_null_only_for_optional_proxy_port(tmp_path: Path) -> None:
    values = configurator.load_yaml_values(yaml_input(tmp_path))
    assert values["communicator_proxy_port"] == ""
    content = EXAMPLE.read_text().replace(
        'vsphere_folder: "replace-template-folder"', "vsphere_folder: null"
    )
    with pytest.raises(configurator.ProfileError, match="must be a string"):
        configurator.load_yaml_values(yaml_input(tmp_path, content))


def test_yaml_rejects_non_string_keys(tmp_path: Path) -> None:
    path = yaml_input(tmp_path, EXAMPLE.read_text() + "1: value\n")
    with pytest.raises(configurator.ProfileError, match="keys must be strings"):
        configurator.load_yaml_values(path)


@pytest.mark.parametrize(
    "overrides",
    [
        {"common_content_library_enabled": True, "common_content_library": ""},
        {"common_content_library_enabled": False, "common_content_library": "library"},
        {
            "common_content_library_enabled": True,
            "common_content_library": "library",
            "common_template_conversion": True,
        },
        {"common_iso_content_library_enabled": True, "common_iso_content_library": ""},
        {
            "common_iso_content_library_enabled": True,
            "common_iso_content_library": "iso-library",
            "common_iso_datastore": "iso-datastore",
        },
        {"common_iso_content_library_enabled": False, "common_iso_datastore": ""},
        {"common_data_source": "disk", "common_http_port_min": 8001},
        {"common_data_source": "disk", "common_http_ip": "192.0.2.1"},
    ],
)
def test_conditional_schema_rejects_ambiguous_modes(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(configurator.ProfileError):
        configurator.validate_values(sample_values(**overrides))


def test_conditional_schema_accepts_content_and_iso_library_modes() -> None:
    configurator.validate_values(
        sample_values(
            common_template_conversion=False,
            common_content_library_enabled=True,
            common_content_library="library",
            common_iso_content_library_enabled=True,
            common_iso_content_library="iso-library",
            common_iso_datastore="",
        )
    )
    configurator.validate_values(sample_values(common_data_source="disk"))


def test_yaml_yes_is_noninteractive_and_generates_complete_schema(
    tmp_path: Path,
) -> None:
    profile = profile_dir(tmp_path)
    source = yaml_input(tmp_path)
    result = invoke(profile, "--input-file", str(source), "--yes")

    assert result.returncode == 0, result.stderr
    assert "Profile review:" not in result.stdout + result.stderr
    assert "vcenter.example.invalid" not in result.stdout + result.stderr
    generated_values: dict[str, object] = {}
    for filename, content in generated(profile).items():
        generated_values.update(configurator.parse_owned_file(filename, content))
    assert (
        configurator.parse_owned_file(
            "scc.pkrvars.hcl", generated(profile)["scc.pkrvars.hcl"]
        )
        == {}
    )
    expected = configurator.load_yaml_values(source)
    assert generated_values == {
        name: value
        for name, value in expected.items()
        if name != "validation_lock_vm"
        and (name != "communicator_proxy_port" or value != "")
    }
    assert all(
        "validation_lock_vm" not in content for content in generated(profile).values()
    )
    assert invoke(profile, "--check").returncode == 0


@pytest.mark.parametrize("answer", [b"n\n", b"\n", b"\x04"])
def test_yaml_confirmation_rejection_and_eof_publish_nothing(
    tmp_path: Path, answer: bytes
) -> None:
    profile = profile_dir(tmp_path)
    source = yaml_input(tmp_path)
    pid, descriptor, terminal_flags = fork_pty_command(
        [
            str(CONFIGURE),
            "--profile-dir",
            str(profile),
            "--input-file",
            str(source),
        ]
    )
    output = bytearray()
    try:
        read_until(
            descriptor,
            output,
            b"Write this profile? [y/N]: ",
            time.monotonic() + 10,
        )
        assert b"Profile review:" in output
        os.write(descriptor, answer)
        status, text, restored = reap_pty(pid, descriptor, output, terminal_flags)
        assert status == 130
        assert restored
        assert "cancelled" in text
        assert list(profile.iterdir()) == []
    finally:
        os.close(descriptor)


def test_yaml_confirmation_yes_publishes_reviewed_profile(tmp_path: Path) -> None:
    profile = profile_dir(tmp_path)
    source = yaml_input(tmp_path)
    pid, descriptor, terminal_flags = fork_pty_command(
        [
            str(CONFIGURE),
            "--profile-dir",
            str(profile),
            "--input-file",
            str(source),
        ]
    )
    output = bytearray()
    try:
        read_until(
            descriptor,
            output,
            b"Write this profile? [y/N]: ",
            time.monotonic() + 10,
        )
        os.write(descriptor, b"yes\n")
        status, text, restored = reap_pty(pid, descriptor, output, terminal_flags)
        assert status == 0
        assert restored
        assert "Profile review:" in text
        assert "Profile created:" in text
        assert invoke(profile, "--check").returncode == 0
    finally:
        os.close(descriptor)


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_yaml_confirmation_signal_publish_nothing(
    tmp_path: Path, signum: signal.Signals
) -> None:
    profile = profile_dir(tmp_path)
    source = yaml_input(tmp_path)
    pid, descriptor, terminal_flags = fork_pty_command(
        [
            str(CONFIGURE),
            "--profile-dir",
            str(profile),
            "--input-file",
            str(source),
        ]
    )
    output = bytearray()
    try:
        read_until(
            descriptor,
            output,
            b"Write this profile? [y/N]: ",
            time.monotonic() + 10,
        )
        os.killpg(pid, signum)
        status, _text, restored = reap_pty(pid, descriptor, output, terminal_flags)
        assert status == 130
        assert restored
        assert list(profile.iterdir()) == []
    finally:
        os.close(descriptor)


@pytest.mark.parametrize(
    "arguments",
    [
        ("--yes",),
        ("--allow-insecure-vsphere",),
        ("--check", "--input-file", "anything.yaml"),
        ("--check", "--yes"),
    ],
)
def test_cli_rejects_incompatible_input_flags(
    tmp_path: Path, arguments: tuple[str, ...]
) -> None:
    result = invoke(profile_dir(tmp_path), *arguments)
    assert result.returncode == 2


def test_insecure_yaml_requires_flag_warns_and_check_warns(tmp_path: Path) -> None:
    source = yaml_input(
        tmp_path,
        EXAMPLE.read_text().replace(
            "vsphere_insecure_connection: false",
            "vsphere_insecure_connection: true",
        ),
    )
    rejected_root = tmp_path / "rejected"
    rejected_root.mkdir()
    rejected_profile = profile_dir(rejected_root)
    rejected = invoke(rejected_profile, "--input-file", str(source), "--yes")
    assert rejected.returncode == 2
    assert "WARNING" in rejected.stderr
    assert "--allow-insecure-vsphere" in rejected.stderr
    assert not any(rejected_profile.iterdir())

    accepted_root = tmp_path / "accepted"
    accepted_root.mkdir()
    accepted_profile = profile_dir(accepted_root)
    accepted = invoke(
        accepted_profile,
        "--input-file",
        str(source),
        "--yes",
        "--allow-insecure-vsphere",
    )
    assert accepted.returncode == 0
    assert "WARNING" in accepted.stderr
    checked = invoke(accepted_profile, "--check")
    assert checked.returncode == 0
    assert "WARNING" in checked.stderr
    assert "vcenter.example.invalid" not in accepted.stderr + checked.stderr


def test_wrapper_refuses_missing_uv_and_runs_offline_after_resolution(
    tmp_path: Path,
) -> None:
    missing = subprocess.run(
        ["/usr/bin/bash", str(CONFIGURE), "--help"],
        cwd=ROOT,
        env={"PATH": str(tmp_path)},
        text=True,
        capture_output=True,
        check=False,
    )
    assert missing.returncode == 127
    assert "uv is required" in missing.stderr
    offline = subprocess.run(
        [str(CONFIGURE), "--help"],
        cwd=ROOT,
        env={**os.environ, "UV_OFFLINE": "true"},
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert offline.returncode == 0, offline.stderr


def test_profile_schema_documents_and_matches_current_platform_gaps() -> None:
    documentation = (ROOT / "docs/getting-started/configure.md").read_text()
    desktop = ROOT / "builds/windows/desktop/11/windows.pkr.hcl"
    desktop_ignored = {
        "common_template_conversion",
        "common_content_library_enabled",
        "common_content_library",
        "common_content_library_ovf",
        "common_content_library_destroy",
        "common_content_library_skip_export",
        "common_http_ip",
        "build_key",
        "ansible_username",
        "ansible_key",
        "communicator_proxy_host",
        "communicator_proxy_port",
    }
    windows_ignored = {
        "common_http_ip",
        "build_key",
        "ansible_username",
        "ansible_key",
        "communicator_proxy_host",
        "communicator_proxy_port",
    }
    sles_ignored = {
        "common_ovf_export_enabled",
        "common_ovf_export_overwrite",
        "common_ovf_export_image_files",
    }
    templates = {
        desktop: desktop_ignored,
        ROOT / "builds/windows/server/2019/windows-server.pkr.hcl": windows_ignored,
        ROOT / "builds/windows/server/2022/windows-server.pkr.hcl": windows_ignored,
        ROOT / "builds/windows/server/2025/windows-server.pkr.hcl": windows_ignored,
        ROOT / "builds/linux/sles/15/linux-sles.pkr.hcl": sles_ignored,
    }
    assert len(configurator.FIELDS) == 39
    assert "acceptance means a value is valid" in documentation
    assert "invoking the Python implementation directly" in documentation
    for template, ignored in templates.items():
        source = template.read_text()
        for name in ignored:
            assert f"`{name}`" in documentation
            assert re.search(rf"\bvar\.{re.escape(name)}\b", source) is None, (
                template.relative_to(ROOT),
                name,
            )
    assert "var.build_username" in desktop.read_text()


def one_image_catalog(image_id: str = "linux-ubuntu-24-04-lts") -> str:
    return (
        "schema_version: 1\n"
        "images:\n"
        f"  {image_id}:\n"
        '    iso_datastore_path: "iso/custom/path"\n'
        '    iso_content_library_item: "custom-item"\n'
        '    iso_file: "custom.iso"\n'
    )


def test_image_discovery_catalog_and_build_filename_contract(tmp_path: Path) -> None:
    sources = configurator.discover_image_sources()
    catalog = configurator.load_images_yaml(images_input(tmp_path), sources)
    project = json.loads((ROOT / "project.json").read_text())
    linux = project["os"][0]
    windows = project["os"][1]
    project_count = sum(
        len(records)
        for distribution in linux["distributions"]
        for records in distribution["versions"].values()
    ) + sum(
        len(records)
        for image_type in windows["types"]
        for records in image_type["versions"].values()
    )

    assert project_count == 27
    assert set(sources) == set(catalog) == EXPECTED_IMAGE_IDS
    assert len(sources) == 27
    assert (
        "BUILD_VARS=\"$(echo \"${BUILD_PATH%/}\" | tr -s '/' | tr '/' '-').pkrvars.hcl\""
        in (ROOT / "build.sh").read_text()
    )
    for image_id, source in sources.items():
        assert source.output_filename == f"{image_id}.pkrvars.hcl"
        _unchanged, original = configurator.transform_image_source(source.content)
        assert original == catalog[image_id]


def test_catalog_iso_coordinates_match_repository_download_evidence(
    tmp_path: Path,
) -> None:
    sources = configurator.discover_image_sources()
    catalog = configurator.load_images_yaml(images_input(tmp_path), sources)
    expected = {
        "linux-centos-10": {
            "iso_datastore_path": "iso/linux/centos-stream/10/amd64",
            "iso_content_library_item": "CentOS-Stream-10-latest-x86_64-dvd1",
            "iso_file": "CentOS-Stream-10-latest-x86_64-dvd1.iso",
        },
        "linux-rocky-10": {
            "iso_datastore_path": "iso/linux/rocky-linux/10/amd64",
            "iso_content_library_item": "Rocky-10.1-x86_64-dvd1",
            "iso_file": "Rocky-10.1-x86_64-dvd1.iso",
        },
        "windows-desktop-11": {
            "iso_datastore_path": "iso/windows/windows-desktop/11/amd64",
            "iso_content_library_item": "windows-11-evaluation",
            "iso_file": "windows-11-evaluation.iso",
        },
    }
    project = (ROOT / "project.json").read_text()
    download = (ROOT / "download.sh").read_text()
    assert 'file_name=$(basename "$download_link")' in download
    assert 'file_name="$custom_filename"' in download
    for image_id, coordinates in expected.items():
        assert catalog[image_id] == coordinates
        _content, source_values = configurator.transform_image_source(
            sources[image_id].content
        )
        assert source_values == coordinates
        assert coordinates["iso_file"] in project


def test_all_catalog_items_follow_source_version_and_basename_conventions(
    tmp_path: Path,
) -> None:
    sources = configurator.discover_image_sources()
    catalog = configurator.load_images_yaml(images_input(tmp_path), sources)
    for image_id, coordinates in catalog.items():
        if image_id == "linux-rhel-10":
            assert coordinates == {
                "iso_datastore_path": "iso/linux/red-hat-enterprise-linux",
                "iso_content_library_item": "rhel-10.2-x86_64-dvd",
                "iso_file": "rhel-10.2-x86_64-dvd.iso",
            }
            continue
        iso_file = coordinates["iso_file"]
        item = coordinates["iso_content_library_item"]
        datastore_segments = coordinates["iso_datastore_path"].split("/")
        assert not item.lower().endswith(".iso"), image_id
        assert item == iso_file[:-4], image_id
        assert sources[image_id].path.parent.name in datastore_segments, image_id


def test_rhel_10_source_targets_exact_10_2_build_contract(tmp_path: Path) -> None:
    sources = configurator.discover_image_sources()
    source = sources["linux-rhel-10"]
    catalog = configurator.load_images_yaml(images_input(tmp_path), sources)

    assert source.path.parent.name == "10"
    assert 'vm_guest_os_version = "10.2"' in source.content
    assert 'vm_guest_os_type = "rhel9_64Guest"' in source.content
    assert catalog["linux-rhel-10"] == {
        "iso_datastore_path": "iso/linux/red-hat-enterprise-linux",
        "iso_content_library_item": "rhel-10.2-x86_64-dvd",
        "iso_file": "rhel-10.2-x86_64-dvd.iso",
    }


def test_rhel_10_2_syntax_accepts_generated_default_storage(tmp_path: Path) -> None:
    executable = shutil.which("packer")
    if executable is None:
        pytest.skip("Packer is not installed")
    profile = profile_dir(tmp_path)
    shared = yaml_input(tmp_path)
    images = images_input(tmp_path)
    generated_profile = invoke(
        profile,
        "--input-file",
        str(shared),
        "--images-file",
        str(images),
        "--yes",
    )
    assert generated_profile.returncode == 0, generated_profile.stderr
    assert (profile / configurator.STORAGE_FILENAME).read_bytes() == (
        configurator.storage_seed_payload()
    )
    variable_files = (
        "vsphere.pkrvars.hcl",
        "build.pkrvars.hcl",
        "ansible.pkrvars.hcl",
        "proxy.pkrvars.hcl",
        "common.pkrvars.hcl",
        "network.pkrvars.hcl",
        configurator.STORAGE_FILENAME,
        "rhsm.pkrvars.hcl",
        "linux-rhel-10.pkrvars.hcl",
    )
    result = subprocess.run(
        [
            executable,
            "validate",
            "-syntax-only",
            *(f"-var-file={profile / name}" for name in variable_files),
            str(ROOT / "builds/linux/rhel/10"),
        ],
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("image_id", sorted(EXPECTED_IMAGE_IDS))
def test_all_catalog_images_replace_only_iso_assignment_values(image_id: str) -> None:
    source = configurator.discover_image_sources()[image_id]
    replacements = {
        "iso_datastore_path": "iso/replacement path/amd64",
        "iso_content_library_item": "replacement item",
        "iso_file": "replacement.ISO",
    }
    rendered, values = configurator.transform_image_source(source.content, replacements)
    assert values != replacements
    _verified, generated = configurator.transform_image_source(rendered)
    assert generated == replacements
    expected = source.content
    for assignment in reversed(configurator.scan_hcl_assignments(source.content)):
        expected = (
            expected[: assignment.value_start]
            + configurator.hcl_value(replacements[assignment.name])
            + expected[assignment.value_end :]
        )
    assert rendered == expected


def test_all_generated_catalog_images_are_packer_fmt_stable(tmp_path: Path) -> None:
    executable = shutil.which("packer")
    if executable is None:
        pytest.skip("Packer is not installed")
    sources = configurator.discover_image_sources()
    catalog = configurator.load_images_yaml(images_input(tmp_path), sources)
    rendered = configurator.render_catalog_images(catalog, sources)
    output = tmp_path / "generated"
    output.mkdir()

    assert len(rendered) == 27
    for image_id, source in sources.items():
        expected, original = configurator.transform_image_source(
            source.content, catalog[image_id]
        )
        assert original == catalog[image_id]
        assert rendered[source.output_filename] == expected.encode()
        (output / source.output_filename).write_bytes(rendered[source.output_filename])

    before = {path.name: path.read_bytes() for path in output.iterdir()}
    result = subprocess.run(
        [executable, "fmt", "-check", "-recursive", str(output)],
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    formatted = subprocess.run(
        [executable, "fmt", "-recursive", str(output)],
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert formatted.returncode == 0, formatted.stdout + formatted.stderr
    assert {path.name: path.read_bytes() for path in output.iterdir()} == before


def test_full_catalog_generation_is_byte_idempotent(tmp_path: Path) -> None:
    profile = profile_dir(tmp_path)
    shared = yaml_input(tmp_path)
    images = images_input(tmp_path)
    arguments = (
        "--input-file",
        str(shared),
        "--images-file",
        str(images),
        "--yes",
    )

    first = invoke(profile, *arguments)
    assert first.returncode == 0, first.stderr
    output_names = {
        source.output_filename
        for source in configurator.discover_image_sources().values()
    }
    before = {name: (profile / name).read_bytes() for name in output_names}

    second = invoke(profile, *arguments)
    assert second.returncode == 0, second.stderr
    assert {name: (profile / name).read_bytes() for name in output_names} == before


def lexical_iso_source() -> str:
    return (
        'description = "comment markers stay text: # // /* */"\n'
        '# iso_file = "commented-hash.iso"\n'
        '// iso_content_library_item = "commented-slash"\n'
        '/* iso_datastore_path = "commented/block" */\n'
        "notes = <<-EOT\n"
        'iso_file = "heredoc-fake.iso"\n'
        'iso_datastore_path = "heredoc/fake"\n'
        "  EOT\n"
        '/* inline block */ iso_datastore_path = "iso/active/path" # path\n'
        'iso_content_library_item = "active-item" // item\n'
        'iso_file = "active.iso"\n'
    )


def test_hcl_lexer_ignores_comments_strings_and_heredoc_bodies() -> None:
    content = lexical_iso_source()
    assignments = configurator.scan_hcl_assignments(content)
    assert [(item.name, item.value) for item in assignments] == [
        ("iso_datastore_path", "iso/active/path"),
        ("iso_content_library_item", "active-item"),
        ("iso_file", "active.iso"),
    ]
    replacements = {
        "iso_datastore_path": "iso/new/path",
        "iso_content_library_item": "new-item",
        "iso_file": "new.iso",
    }
    rendered, original = configurator.transform_image_source(content, replacements)
    assert original == {
        "iso_datastore_path": "iso/active/path",
        "iso_content_library_item": "active-item",
        "iso_file": "active.iso",
    }
    for assignment in reversed(assignments):
        content = (
            content[: assignment.value_start]
            + configurator.hcl_value(replacements[assignment.name])
            + content[assignment.value_end :]
        )
    assert rendered == content
    assert "commented-hash.iso" in rendered
    assert "heredoc-fake.iso" in rendered
    assert "comment markers stay text: # // /* */" in rendered


def test_hcl_lexer_requires_active_top_level_assignments() -> None:
    commented_only = (
        '# iso_datastore_path = "iso/commented"\n'
        '// iso_content_library_item = "commented"\n'
        '/* iso_file = "commented.iso" */\n'
    )
    with pytest.raises(configurator.ProfileError, match="missing exact"):
        configurator.transform_image_source(commented_only)

    nested = (
        "settings = {\n"
        '  iso_datastore_path = "iso/nested"\n'
        "}\n"
        'iso_content_library_item = "item"\n'
        'iso_file = "file.iso"\n'
    )
    with pytest.raises(configurator.ProfileError, match="top-level"):
        configurator.transform_image_source(nested)


def test_hcl_lexer_counts_only_active_duplicates() -> None:
    one_active = lexical_iso_source() + '# iso_file = "another-comment.iso"\n'
    _rendered, values = configurator.transform_image_source(one_active)
    assert values["iso_file"] == "active.iso"
    duplicate = lexical_iso_source() + 'iso_file = "second-active.iso"\n'
    with pytest.raises(configurator.ProfileError, match="duplicate"):
        configurator.transform_image_source(duplicate)


@pytest.mark.parametrize(
    "assignment",
    [
        'metadata = { vsphere_password = "CANARY" }',
        'metadata = { secret-key = "CANARY" }',
        'metadata = { VsPhErE-PaSsWoRd = "CANARY" }',
        'metadata = { PkR-VaR-vsphere-password = "CANARY" }',
        'metadata = { "vsphere_password" = "CANARY" }',
    ],
)
def test_hcl_lexer_rejects_forbidden_assignments_at_every_depth(
    assignment: str,
) -> None:
    with pytest.raises(
        configurator.ProfileError, match="forbidden assignment"
    ) as error:
        configurator.scan_hcl_assignments(assignment)
    assert "CANARY" not in str(error.value)


def test_hcl_lexer_ignores_inactive_forbidden_assignment_text() -> None:
    content = (
        '# metadata = { vsphere_password = "CANARY" }\n'
        'description = "secret-key = CANARY"\n'
        "notes = <<EOT\n"
        'PkR-VaR-vsphere-password = "CANARY"\n'
        "EOT\n"
        'mapping = { for secret in [] : "secret-key" => secret }\n'
    )
    assert configurator.scan_hcl_assignments(content) == ()


@pytest.mark.parametrize(
    "content",
    [
        'value = "unterminated\n',
        "/* unterminated\n",
        "value = <<EOF\nunterminated\n",
        "value = {\n",
        "value = ]\n",
        'value = "bad\\qescape"\n',
    ],
)
def test_hcl_lexer_rejects_malformed_or_unterminated_states(content: str) -> None:
    with pytest.raises(configurator.ProfileError):
        configurator.scan_hcl_assignments(content)


@pytest.mark.parametrize(
    "assignment",
    [
        'iso_file = file("expression.iso")',
        'iso_file = "first.iso" + "second.iso"',
        'iso_file = "${var.dynamic}.iso"',
        'iso_file = "inline.iso" /* block comment */',
        'iso_file = "noncanonical\\/escape.iso"',
        'iso_file = "multiline\nvalue.iso"',
    ],
)
def test_hcl_lexer_rejects_noncanonical_iso_rhs(assignment: str) -> None:
    content = (
        'iso_datastore_path = "iso/path"\n'
        'iso_content_library_item = "item"\n'
        f"{assignment}\n"
    )
    with pytest.raises(configurator.ProfileError):
        configurator.transform_image_source(content)


@pytest.mark.parametrize(
    "content",
    [
        "schema_version: 1\nimages: {}\n",
        "schema_version: 1\nunknown: {}\n",
        one_image_catalog()
        + "  linux-ubuntu-24-04-lts:\n"
        + "    iso_datastore_path: duplicate\n"
        + "    iso_content_library_item: duplicate\n"
        + "    iso_file: duplicate.iso\n",
        "schema_version: 1\nimages:\n  unknown-image:\n    iso_datastore_path: x\n    iso_content_library_item: y\n    iso_file: z.iso\n",
        "schema_version: 1\nimages:\n  linux-ubuntu-24-04-lts:\n    iso_datastore_path: x\n    iso_file: z.iso\n",
        "schema_version: 1\nimages:\n  linux-ubuntu-24-04-lts:\n    iso_datastore_path: x\n    iso_content_library_item: y\n    iso_file: z.iso\n    extra: value\n",
        "schema_version: 1\nimages:\n  linux-ubuntu-24-04-lts: &image\n    iso_datastore_path: x\n    iso_content_library_item: y\n    iso_file: z.iso\n",
        "schema_version: 1\nimages:\n  linux-ubuntu-24-04-lts:\n    <<: {iso_file: z.iso}\n",
        "schema_version: 1\nimages:\n  linux-ubuntu-24-04-lts: !custom\n    iso_datastore_path: x\n    iso_content_library_item: y\n    iso_file: z.iso\n",
        "schema_version: 1\nimages:\n  linux-ubuntu-24-04-lts:\n    iso_datastore_path: 123\n    iso_content_library_item: y\n    iso_file: z.iso\n",
        "schema_version: 1\nimages:\n  linux-ubuntu-24-04-lts: [x]\n",
        "---\nschema_version: 1\nimages: {}\n---\nimages: {}\n",
    ],
)
def test_images_yaml_rejects_schema_and_yaml_hazards(
    tmp_path: Path, content: str
) -> None:
    with pytest.raises(configurator.ProfileError):
        configurator.load_images_yaml(
            images_input(tmp_path, content), configurator.discover_image_sources()
        )


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("iso_datastore_path", "/leading/path"),
        ("iso_datastore_path", "trailing/path/"),
        ("iso_datastore_path", "empty//segment"),
        ("iso_datastore_path", "dot/./segment"),
        ("iso_datastore_path", "parent/../segment"),
        ("iso_datastore_path", "back\\slash"),
        ("iso_content_library_item", "path/item"),
        ("iso_content_library_item", ".."),
        ("iso_file", "path/file.iso"),
        ("iso_file", "file.img"),
        ("iso_file", ".."),
        ("iso_file", "unsafe\n.iso"),
        ("iso_file", "unsafe\u202e.iso"),
        ("iso_content_library_item", "x" * (configurator.MAX_VALUE_LENGTH + 1)),
    ],
)
def test_image_coordinate_validation_rejects_ambiguous_values(
    name: str, value: str
) -> None:
    values = {
        "iso_datastore_path": "iso/path",
        "iso_content_library_item": "item",
        "iso_file": "file.iso",
    }
    values[name] = value
    with pytest.raises(configurator.ProfileError):
        configurator.validate_iso_coordinates(values)


def test_images_yaml_requires_yaml_suffix_and_safe_metadata(tmp_path: Path) -> None:
    sources = configurator.discover_image_sources()
    yml = tmp_path / "images.yml"
    yml.write_text(one_image_catalog())
    yml.chmod(0o600)
    with pytest.raises(configurator.ProfileError, match="--images-file"):
        configurator.load_images_yaml(yml, sources)
    unsafe = images_input(tmp_path, one_image_catalog())
    unsafe.chmod(0o644)
    with pytest.raises(configurator.ProfileError, match="0600"):
        configurator.load_images_yaml(unsafe, sources)


def test_images_yaml_rejects_links_invalid_utf8_and_oversize(tmp_path: Path) -> None:
    sources = configurator.discover_image_sources()
    source = images_input(tmp_path, one_image_catalog())
    link = tmp_path / "linked-images.yaml"
    link.symlink_to(source)
    with pytest.raises(configurator.ProfileError, match="symlink"):
        configurator.load_images_yaml(link, sources)
    hardlink = tmp_path / "hardlinked-images.yaml"
    os.link(source, hardlink)
    with pytest.raises(configurator.ProfileError, match="hardlinked"):
        configurator.load_images_yaml(source, sources)
    hardlink.unlink()
    source.unlink()

    invalid = tmp_path / "invalid-images.yaml"
    invalid.write_bytes(b"\xff")
    invalid.chmod(0o600)
    with pytest.raises(configurator.ProfileError, match="UTF-8"):
        configurator.load_images_yaml(invalid, sources)

    oversized = tmp_path / "oversized-images.yaml"
    oversized.write_bytes(b"a" * (configurator.MAX_FILE_BYTES + 1))
    oversized.chmod(0o600)
    with pytest.raises(configurator.ProfileError, match="64 KiB"):
        configurator.load_images_yaml(oversized, sources)


def test_catalog_subset_replaces_selected_and_preserves_passthrough(
    tmp_path: Path,
) -> None:
    profile = profile_dir(tmp_path)
    shared = yaml_input(tmp_path)
    assert invoke(profile, "--input-file", str(shared), "--yes").returncode == 0
    selected = profile / "linux-ubuntu-24-04-lts.pkrvars.hcl"
    selected.write_text("old selected content\n")
    selected.chmod(0o640)
    passthrough = profile / "linux-rhel-9.pkrvars.hcl"
    passthrough.write_text("preserve exact bytes\n")
    passthrough.chmod(0o640)
    images = images_input(tmp_path, one_image_catalog())

    result = invoke(
        profile,
        "--input-file",
        str(shared),
        "--images-file",
        str(images),
        "--yes",
    )

    assert result.returncode == 0, result.stderr
    assert passthrough.read_text() == "preserve exact bytes\n"
    assert stat.S_IMODE(passthrough.stat().st_mode) == 0o640
    assert "custom.iso" in selected.read_text()
    assert "old selected content" not in selected.read_text()
    assert stat.S_IMODE(selected.stat().st_mode) == 0o600
    assert "custom.iso" not in result.stdout + result.stderr
    assert invoke(profile, "--check").returncode == 0
    checked = invoke(profile, "--check", "--images-file", str(images))
    assert checked.returncode == 0, checked.stderr


def test_catalog_check_detects_missing_and_stale_selected_files(tmp_path: Path) -> None:
    profile = profile_dir(tmp_path)
    shared = yaml_input(tmp_path)
    images = images_input(tmp_path, one_image_catalog())
    assert (
        invoke(
            profile,
            "--input-file",
            str(shared),
            "--images-file",
            str(images),
            "--yes",
        ).returncode
        == 0
    )
    target = profile / "linux-ubuntu-24-04-lts.pkrvars.hcl"
    target.write_text(target.read_text().replace("custom.iso", "stale.iso"))
    stale = invoke(profile, "--check", "--images-file", str(images))
    assert stale.returncode == 2
    assert "not canonical" in stale.stderr
    assert "stale.iso" not in stale.stderr
    assert invoke(profile, "--check").returncode == 0
    target.unlink()
    missing = invoke(profile, "--check", "--images-file", str(images))
    assert missing.returncode == 2
    assert "is missing" in missing.stderr


def test_catalog_check_rejects_unsafe_selected_file_mode(tmp_path: Path) -> None:
    profile = profile_dir(tmp_path)
    shared = yaml_input(tmp_path)
    images = images_input(tmp_path, one_image_catalog())
    assert (
        invoke(
            profile,
            "--input-file",
            str(shared),
            "--images-file",
            str(images),
            "--yes",
        ).returncode
        == 0
    )
    target = profile / "linux-ubuntu-24-04-lts.pkrvars.hcl"
    target.chmod(0o640)
    result = invoke(profile, "--check", "--images-file", str(images))
    assert result.returncode == 2
    assert "expected 0600" in result.stderr


def test_catalog_validation_failure_preserves_existing_generation(
    tmp_path: Path,
) -> None:
    profile = profile_dir(tmp_path)
    shared = yaml_input(tmp_path)
    assert invoke(profile, "--input-file", str(shared), "--yes").returncode == 0
    before = {entry.name: entry.read_bytes() for entry in profile.iterdir()}
    invalid = images_input(tmp_path, one_image_catalog("unknown-canary-image"))
    result = invoke(
        profile,
        "--input-file",
        str(shared),
        "--images-file",
        str(invalid),
        "--yes",
    )
    assert result.returncode == 2
    assert "unknown-canary-image" not in result.stderr
    assert {entry.name: entry.read_bytes() for entry in profile.iterdir()} == before


def test_images_file_requires_shared_input_except_for_check(tmp_path: Path) -> None:
    profile = profile_dir(tmp_path)
    images = images_input(tmp_path, one_image_catalog())
    rejected = invoke(profile, "--images-file", str(images), "--yes")
    assert rejected.returncode == 2
    check = invoke(profile, "--check", "--images-file", str(images))
    assert check.returncode == 2
    assert "profile is incomplete" in check.stderr


def fake_image_repository(tmp_path: Path) -> tuple[Path, Path, Path]:
    root = tmp_path / "repository"
    leaf = root / "builds/linux/test/1"
    leaf.mkdir(parents=True)
    context = leaf / "linux-test.pkr.hcl"
    context.write_text(
        'source "null" "test" {}\nbuild { sources = ["source.null.test"] }\n'
    )
    context.chmod(0o644)
    source = leaf / "linux-test.pkrvars.hcl.example"
    source.write_text(
        configurator.discover_image_sources()["linux-ubuntu-24-04-lts"].content
    )
    source.chmod(0o644)
    return root, source, context


@pytest.mark.parametrize(
    "mutation",
    [
        lambda source: source.chmod(0o666),
        lambda source: source.write_text(
            source.read_text() + 'vsphere_password = "forbidden"\n'
        ),
        lambda source: source.write_text(
            source.read_text() + 'iso_file = "duplicate.iso"\n'
        ),
        lambda source: source.write_text(
            source.read_text().replace(
                'iso_file                 = "ubuntu-24.04.3-live-server-amd64.iso"\n',
                "",
            )
        ),
        lambda source: source.write_text(
            source.read_text().replace(
                'iso_file                 = "ubuntu-24.04.3-live-server-amd64.iso"',
                'iso_file                 = file("unsupported")',
            )
        ),
    ],
)
def test_image_source_discovery_rejects_unsafe_or_ambiguous_content(
    tmp_path: Path, mutation: object
) -> None:
    root, source, _context = fake_image_repository(tmp_path)
    mutation(source)
    with pytest.raises(configurator.ProfileError):
        configurator.discover_image_sources(root)


def test_image_source_discovery_rejects_links_ambiguity_and_missing_context(
    tmp_path: Path,
) -> None:
    root, source, context = fake_image_repository(tmp_path)
    hardlink = source.with_name("hardlink.pkrvars.hcl.example")
    os.link(source, hardlink)
    with pytest.raises(configurator.ProfileError):
        configurator.discover_image_sources(root)
    hardlink.unlink()

    link = source.with_name("linked.pkrvars.hcl.example")
    link.symlink_to(source)
    with pytest.raises(configurator.ProfileError):
        configurator.discover_image_sources(root)
    link.unlink()

    second = source.with_name("second.pkrvars.hcl.example")
    second.write_text(source.read_text())
    second.chmod(0o644)
    with pytest.raises(configurator.ProfileError, match="ambiguous"):
        configurator.discover_image_sources(root)
    second.unlink()

    context.unlink()
    with pytest.raises(configurator.ProfileError, match="no Packer context"):
        configurator.discover_image_sources(root)
    variables = context.with_name("variables.pkr.hcl")
    variables.write_text('variable "iso_file" { type = string }\n')
    variables.chmod(0o644)
    with pytest.raises(configurator.ProfileError, match="no Packer context"):
        configurator.discover_image_sources(root)

    outside = tmp_path / "outside.pkrvars.hcl.example"
    outside.write_text(source.read_text())
    outside.chmod(0o644)
    with pytest.raises(configurator.ProfileError, match="escapes"):
        configurator.read_repository_example(outside, root)


@pytest.mark.parametrize(
    "context_content",
    [
        'variable "iso_file" { type = string }\n',
        'source "null" "test" {}\n',
        'build { sources = ["source.null.test"] }\n',
        '# source "null" "test" {}\n# build {}\n',
        'description = "source and build are not blocks"\n',
        'notes = <<EOT\nsource "null" "test" {}\nbuild {}\nEOT\n',
    ],
)
def test_image_source_discovery_requires_active_source_and_build_blocks(
    tmp_path: Path, context_content: str
) -> None:
    root, _source, context = fake_image_repository(tmp_path)
    context.write_text(context_content)
    with pytest.raises(configurator.ProfileError, match="no Packer context"):
        configurator.discover_image_sources(root)


def test_image_source_discovery_accepts_source_and_build_in_separate_files(
    tmp_path: Path,
) -> None:
    root, _source, context = fake_image_repository(tmp_path)
    context.write_text('source "null" "test" {}\n')
    build = context.with_name("build.pkr.hcl")
    build.write_text('build { sources = ["source.null.test"] }\n')
    build.chmod(0o644)
    assert set(configurator.discover_image_sources(root)) == {"linux-test-1"}


def test_catalog_image_stage_failure_preserves_complete_old_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile = profile_dir(tmp_path)
    assert run_interactive(profile)[0] == 0
    before = {entry.name: entry.read_bytes() for entry in profile.iterdir()}
    sources = configurator.discover_image_sources()
    catalog = configurator.load_images_yaml(
        images_input(tmp_path, one_image_catalog()), sources
    )
    image_files = configurator.render_catalog_images(catalog, sources)
    selected = next(iter(image_files))
    context = configurator.acquire_profile(profile)
    real_create = configurator.create_file

    def fail_selected(
        directory_fd: int, filename: str, payload: bytes, mode: int
    ) -> None:
        if filename == selected:
            raise OSError("injected catalog stage failure")
        real_create(directory_fd, filename, payload, mode)

    monkeypatch.setattr(configurator, "create_file", fail_selected)
    try:
        with pytest.raises(OSError, match="catalog stage"):
            configurator.publish_profile(context, sample_values(), image_files)
    finally:
        configurator.close_profile(context)
    assert {entry.name: entry.read_bytes() for entry in profile.iterdir()} == before
    assert artifact_names(profile) == ()


@pytest.mark.parametrize("answer", [b"n\n", b"\x04"])
def test_catalog_review_is_sorted_and_single_confirmation_can_cancel(
    tmp_path: Path, answer: bytes
) -> None:
    profile = profile_dir(tmp_path)
    shared = yaml_input(tmp_path)
    content = (
        one_image_catalog("windows-server-2025")
        + one_image_catalog("linux-ubuntu-24-04-lts").split("images:\n", 1)[1]
    )
    images = images_input(tmp_path, content)
    pid, descriptor, terminal_flags = fork_pty_command(
        [
            str(CONFIGURE),
            "--profile-dir",
            str(profile),
            "--input-file",
            str(shared),
            "--images-file",
            str(images),
        ]
    )
    output = bytearray()
    try:
        read_until(
            descriptor,
            output,
            b"Write this profile? [y/N]: ",
            time.monotonic() + 10,
        )
        text = output.decode(errors="replace")
        assert text.count("Profile review:") == 1
        assert text.count("Image review:") == 1
        assert text.index("linux-ubuntu-24-04-lts:") < text.index(
            "windows-server-2025:"
        )
        assert text.count("custom.iso") == 2
        os.write(descriptor, answer)
        status, _text, restored = reap_pty(pid, descriptor, output, terminal_flags)
        assert status == 130
        assert restored
        assert list(profile.iterdir()) == []
    finally:
        os.close(descriptor)


def test_catalog_review_signal_leaves_profile_unchanged(tmp_path: Path) -> None:
    profile = profile_dir(tmp_path)
    shared = yaml_input(tmp_path)
    images = images_input(tmp_path, one_image_catalog())
    pid, descriptor, terminal_flags = fork_pty_command(
        [
            str(CONFIGURE),
            "--profile-dir",
            str(profile),
            "--input-file",
            str(shared),
            "--images-file",
            str(images),
        ]
    )
    output = bytearray()
    try:
        read_until(
            descriptor,
            output,
            b"Write this profile? [y/N]: ",
            time.monotonic() + 10,
        )
        os.killpg(pid, signal.SIGINT)
        status, _text, restored = reap_pty(pid, descriptor, output, terminal_flags)
        assert status == 130
        assert restored
        assert list(profile.iterdir()) == []
    finally:
        os.close(descriptor)


def test_hcl_escaping_stable_order_and_packer_syntax(tmp_path: Path) -> None:
    values = {
        field.name: VALUES.get(field.name, field.default)
        for field in configurator.FIELDS
    }
    values["vsphere_folder"] = 'folder "quoted" \\ ${not_template} %{if nope}'
    first = configurator.render_file("vsphere.pkrvars.hcl", values)
    second = configurator.render_file(
        "vsphere.pkrvars.hcl", dict(reversed(tuple(values.items())))
    )
    assert first == second
    assert (
        configurator.parse_owned_file("vsphere.pkrvars.hcl", first)["vsphere_folder"]
        == values["vsphere_folder"]
    )
    assert "$${not_template}" in first
    assert "%%{if nope}" in first
    hcl = tmp_path / "vsphere.pkrvars.hcl"
    hcl.write_text(first)
    result = subprocess.run(
        ["packer", "fmt", "-check", str(hcl)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "name",
    [
        "vsphere_username",
        "vsphere_password",
        "communicator_proxy_username",
        "communicator_proxy_password",
        "vm_inst_os_key_standard",
        "vm_inst_os_key_datacenter",
        "vm_inst_os_key_pro",
        "vm_inst_os_key_ent",
        "rhsm_activation_key",
        "rhsm_organization",
        "scc_email",
        "scc_code",
        "hcp_client_id",
        "hcp_client_secret",
        "hcp_project_id",
        "build_password",
        "build_password_encrypted",
        "access_token",
        "ssh_private_key",
    ],
)
def test_forbidden_assignment_names_are_classified(name: str) -> None:
    assert configurator.forbidden_name(name)


def test_xtrace_adds_no_disclosure_beyond_visible_prompt_and_review(
    tmp_path: Path,
) -> None:
    canary = "CANARY-MUST-NOT-LEAK"
    normal_root = tmp_path / "normal"
    traced_root = tmp_path / "traced"
    normal_root.mkdir()
    traced_root.mkdir()
    normal_path = profile_dir(normal_root)
    traced_path = profile_dir(traced_root)
    override = {"vsphere_endpoint": f"{canary}.example.com\n".encode()}
    normal_status, normal_output, _ = run_interactive(normal_path, override)
    traced_status, traced_output, _ = run_interactive(
        traced_path, override, xtrace=True
    )
    assert normal_status == traced_status == 0
    assert normal_output.count(canary) >= 1
    assert traced_output.count(canary) == normal_output.count(canary)

    target = traced_path / "vsphere.pkrvars.hcl"
    target.write_text(target.read_text() + f'vsphere_password = "{canary}"\n')
    result = invoke(traced_path, "--check")
    assert result.returncode == 2
    assert canary not in result.stdout + result.stderr
    assert "forbidden assignment" in result.stderr


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda text: text.replace("schema=1", "schema=2"), "schema marker"),
        (lambda text: text + 'unknown_safe_name = "x"\n', "unknown or duplicate"),
    ],
)
def test_check_detects_schema_policy_and_assignment_drift(
    tmp_path: Path, mutation: object, message: str
) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    target = path / "vsphere.pkrvars.hcl"
    target.write_text(mutation(target.read_text()))
    result = invoke(path, "--check")
    assert result.returncode == 2
    assert message in result.stderr


def test_check_rejects_unknown_tool_owned_file(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    unknown = path / "unexpected.pkrvars.hcl"
    unknown.write_text(
        "# packer-profile-configurator schema=1 file=unexpected.pkrvars.hcl\n"
    )
    unknown.chmod(0o600)
    result = invoke(path, "--check")
    assert result.returncode == 2
    assert "unknown tool-owned file" in result.stderr


def prepare_real_build_harness(
    tmp_path: Path,
) -> tuple[Path, Path, Path, dict[str, str]]:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    shutil.copy2(ROOT / "build.sh", checkout / "build.sh")
    shutil.copy2(ROOT / "project.json", checkout / "project.json")
    scripts = checkout / "scripts"
    scripts.mkdir()
    shutil.copy2(ROOT / "scripts/packer-run", scripts / "packer-run")
    shutil.copy2(ROOT / "scripts/packer-state", scripts / "packer-state")
    for relative in (
        "linux/ubuntu/24-04-lts",
        "linux/rhel/9",
        "linux/sles/15",
        "windows/server/2025",
    ):
        (checkout / "builds" / relative).mkdir(parents=True)

    log = checkout / "packer.jsonl"
    binary_dir = checkout / "bin"
    binary_dir.mkdir()
    fake_packer = binary_dir / "packer"
    fake_packer.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib, sys\n"
        "if sys.argv[1:] == ['version']:\n"
        "    print('Packer v1.15.4')\n"
        "    raise SystemExit\n"
        "missing = [arg[10:] for arg in sys.argv[1:] if arg.startswith('-var-file=') and not pathlib.Path(arg[10:]).is_file()]\n"
        "record = {'argv': sys.argv[1:], 'missing': missing, 'state': {name: os.environ.get(name) for name in ('PACKER_LOG', 'PACKER_ARTIFACTS_DIR', 'PKR_VAR_packer_artifacts_dir', 'PKR_VAR_packer_build_timestamp', 'PKR_VAR_packer_run_id')}}\n"
        "with pathlib.Path(os.environ['PACKER_TEST_LOG']).open('a') as stream:\n"
        "    stream.write(json.dumps(record, sort_keys=True) + '\\n')\n"
        "raise SystemExit(42 if missing else 0)\n"
    )
    fake_packer.chmod(0o755)

    state_root = tmp_path / "state"
    state_config = tmp_path / "packer-state.json"
    state_config.write_text(
        json.dumps(
            {
                "paths": {
                    "artifacts": str(state_root / "artifacts"),
                    "manifests": str(state_root / "manifests"),
                    "logs": str(state_root / "logs/packer.log"),
                    "cache": str(state_root / "cache"),
                    "runtime": str(state_root / "runtime"),
                    "configuration": str(state_root / "configuration"),
                }
            }
        )
    )
    path = profile_dir(tmp_path)
    assert run_interactive(path)[0] == 0
    environment = {
        **os.environ,
        "PATH": f"{binary_dir}:{os.environ['PATH']}",
        "PACKER_TEST_LOG": str(log),
        "PACKER_STATE_PROJECT_CONFIG": str(state_config),
        "PACKER_RUN_ID": "profile-test",
        "PACKER_BUILD_TIMESTAMP": "20260805T120000Z",
    }
    return checkout, path, log, environment


@pytest.mark.parametrize(
    ("arguments", "build_path", "shared_files"),
    [
        (
            ("--os", "Linux", "--dist", "Ubuntu Server", "--version", "24.04"),
            "linux/ubuntu/24-04-lts",
            (
                "vsphere.pkrvars.hcl",
                "build.pkrvars.hcl",
                "ansible.pkrvars.hcl",
                "proxy.pkrvars.hcl",
                "common.pkrvars.hcl",
                "network.pkrvars.hcl",
                "linux-storage.pkrvars.hcl",
            ),
        ),
        (
            ("--os", "Linux", "--dist", "Red Hat Enterprise Linux", "--version", "9"),
            "linux/rhel/9",
            (
                "vsphere.pkrvars.hcl",
                "build.pkrvars.hcl",
                "ansible.pkrvars.hcl",
                "proxy.pkrvars.hcl",
                "common.pkrvars.hcl",
                "network.pkrvars.hcl",
                "linux-storage.pkrvars.hcl",
                "rhsm.pkrvars.hcl",
            ),
        ),
        (
            (
                "--os",
                "Linux",
                "--dist",
                "SUSE Linux Enterprise Server",
                "--version",
                "15",
            ),
            "linux/sles/15",
            (
                "vsphere.pkrvars.hcl",
                "build.pkrvars.hcl",
                "ansible.pkrvars.hcl",
                "network.pkrvars.hcl",
                "proxy.pkrvars.hcl",
                "common.pkrvars.hcl",
                "scc.pkrvars.hcl",
            ),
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
                "Standard",
            ),
            "windows/server/2025",
            (
                "vsphere.pkrvars.hcl",
                "build.pkrvars.hcl",
                "ansible.pkrvars.hcl",
                "proxy.pkrvars.hcl",
                "common.pkrvars.hcl",
            ),
        ),
    ],
)
def test_real_build_run_and_state_wrappers_consume_exact_profile_files(
    tmp_path: Path,
    arguments: tuple[str, ...],
    build_path: str,
    shared_files: tuple[str, ...],
) -> None:
    checkout, path, log, environment = prepare_real_build_harness(tmp_path)
    per_image = build_path.replace("/", "-") + ".pkrvars.hcl"
    (path / per_image).write_text("")
    result = subprocess.run(
        [str(checkout / "build.sh"), *arguments, "--auto-continue", str(path)],
        cwd=checkout,
        env=environment,
        input="q\n",
        text=True,
        capture_output=True,
        check=False,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    assert calls[0]["argv"] == ["init", f"{checkout / 'builds' / build_path}/"]
    build = calls[1]
    var_files = tuple(
        Path(argument.removeprefix("-var-file=")).name
        for argument in build["argv"]
        if argument.startswith("-var-file=")
    )
    assert var_files == (*shared_files, per_image)
    assert build["missing"] == []
    assert build["state"] == {
        "PACKER_ARTIFACTS_DIR": str(tmp_path / "state/artifacts"),
        "PACKER_LOG": "1",
        "PKR_VAR_packer_artifacts_dir": str(tmp_path / "state/artifacts"),
        "PKR_VAR_packer_build_timestamp": "20260805T120000Z",
        "PKR_VAR_packer_run_id": "profile-test",
    }


def test_per_image_file_is_a_separate_build_requirement(tmp_path: Path) -> None:
    checkout, path, log, environment = prepare_real_build_harness(tmp_path)
    subprocess.run(
        [
            str(checkout / "build.sh"),
            "--os",
            "Linux",
            "--dist",
            "Ubuntu Server",
            "--version",
            "24.04",
            "--auto-continue",
            str(path),
        ],
        cwd=checkout,
        env=environment,
        input="q\n",
        text=True,
        capture_output=True,
        check=False,
        timeout=20,
    )
    build = [json.loads(line) for line in log.read_text().splitlines()][1]
    assert tuple(Path(item).name for item in build["missing"]) == (
        "linux-ubuntu-24-04-lts.pkrvars.hcl",
    )


def test_noninteractive_create_is_refused(tmp_path: Path) -> None:
    path = profile_dir(tmp_path)
    result = subprocess.run(
        [str(CONFIGURE), "--profile-dir", str(path)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        start_new_session=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 2
    assert "controlling TTY" in result.stderr
    assert list(path.iterdir()) == []
