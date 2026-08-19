"""Secure Infisical bootstrap, write, and runtime operations."""

from __future__ import annotations

import argparse
import fcntl
import getpass
import json
import os
import re
import secrets as secure_random
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import termios
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NoReturn
from urllib.parse import quote, urlencode, urlsplit

CLOUD_DOMAIN = "https://app.infisical.com"
ENVIRONMENTS = (
    {"name": "Development", "slug": "dev"},
    {"name": "Staging", "slug": "staging"},
    {"name": "Production", "slug": "prod"},
)
KEY_PATHS = {
    "PKR_VAR_vsphere_username": "/packer/vsphere",
    "PKR_VAR_vsphere_password": "/packer/vsphere",
    "PKR_VAR_communicator_proxy_username": "/packer/vsphere",
    "PKR_VAR_communicator_proxy_password": "/packer/vsphere",
    "PKR_VAR_vm_inst_os_key_standard": "/packer/windows",
    "PKR_VAR_vm_inst_os_key_datacenter": "/packer/windows",
    "PKR_VAR_vm_inst_os_key_pro": "/packer/windows",
    "PKR_VAR_vm_inst_os_key_ent": "/packer/windows",
    "PKR_VAR_rhsm_activation_key": "/packer/rhel",
    "PKR_VAR_rhsm_organization": "/packer/rhel",
    "PKR_VAR_scc_email": "/packer/sles",
    "PKR_VAR_scc_code": "/packer/sles",
    "HCP_CLIENT_ID": "/packer/hcp",
    "HCP_CLIENT_SECRET": "/packer/hcp",
    "HCP_PROJECT_ID": "/packer/hcp",
}
PATHS = tuple(dict.fromkeys(KEY_PATHS.values()))
GROUPS = ("vsphere", "windows", "rhel", "sles", "hcp", "proxy")
PLACEHOLDER_PREFIX = "PACKER_INVALID_PLACEHOLDER_V1_"
PLACEHOLDER_COMMENT = "MUST REPLACE BEFORE PACKER USE"
PROJECT_PATTERN = re.compile(r"iac-p(0|[1-9][0-9]*)")
IDENTIFIER_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")
PROJECT_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
SLUG_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
TOKEN_PATTERN = re.compile(r"[-A-Za-z0-9._~+/]+=*")
ENV_KEY_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
MAX_REQUEST = 128 * 1024
MAX_RESPONSE = 8 * 1024 * 1024
CURL_CONNECT_TIMEOUT_SECONDS = 10
CURL_TOTAL_TIMEOUT_SECONDS = 60
MAX_SECRET = 64 * 1024
MAX_LOCAL_SECRET_FILE = 4 * MAX_SECRET + 4096
LOCAL_SECRET_DESCRIPTORS = {
    "/packer/vsphere": (
        Path(".config/packer/vsphere.env"),
        frozenset({"PKR_VAR_vsphere_username", "PKR_VAR_vsphere_password"}),
    ),
    "/packer/rhel": (
        Path(".config/packer/rhel.env"),
        frozenset({"PKR_VAR_rhsm_activation_key", "PKR_VAR_rhsm_organization"}),
    ),
}
RUNTIME_AUTH_VARIABLES = (
    "INFISICAL_TOKEN",
    "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID",
    "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET",
)
MAX_CLIENT_CREDENTIAL = 1024
MAX_APPROVAL_ID = 256
MAX_PENDING_OPERATIONS = len(ENVIRONMENTS) * len(KEY_PATHS)
APPROVAL_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*")
METADATA_KEYS = {
    "schema_version",
    "organization_id",
    "project_id",
    "project_slug",
    "project_name",
    "domain",
    "environments",
    "paths",
}
OPTIONAL_METADATA_KEYS = {"configuratorClientId", "pendingOperations"}


class AutomationError(Exception):
    def __init__(self, message: str, status: int = 1):
        super().__init__(message)
        self.message = message
        self.status = status


class ProviderTransportError(AutomationError):
    pass


class ProviderSchemaError(AutomationError):
    pass


def fail(message: str, status: int = 1) -> NoReturn:
    raise AutomationError(message, status)


def normalize_domain(value: str) -> str:
    domain = value.rstrip("/")
    parsed = urlsplit(domain)
    try:
        port = parsed.port
    except ValueError:
        fail("domain must be a valid HTTPS origin", 2)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        fail("domain must be a valid HTTPS origin", 2)
    return domain


def validate_project_name(value: str) -> str:
    if PROJECT_PATTERN.fullmatch(value) is None:
        fail("project must use the exact iac-pN form", 2)
    return value


def validate_token(value: str, label: str = "INFISICAL_TOKEN") -> str:
    if TOKEN_PATTERN.fullmatch(value) is None:
        fail(f"{label} is invalid")
    return value


def default_metadata_path(project_name: str) -> Path:
    state_home = os.environ.get("XDG_STATE_HOME")
    if state_home is None:
        home = os.environ.get("HOME")
        if not home:
            fail("HOME is required", 2)
        state_home = str(Path(home) / ".local/state")
    return (
        Path(state_home)
        / "packer-examples-for-vsphere"
        / f"infisical-{project_name}.json"
    )


def default_local_secret_path(secret_path: str) -> Path:
    descriptor = LOCAL_SECRET_DESCRIPTORS.get(secret_path)
    if descriptor is None:
        fail("Infisical runtime authentication is required for the selected path")
    home = os.environ.get("HOME")
    if not home:
        fail("HOME is required for the local fallback", 2)
    home_path = Path(home)
    if not home_path.is_absolute() or any(
        component in {".", ".."} for component in home_path.parts
    ):
        fail("HOME must be an absolute path without traversal components", 2)
    return home_path / descriptor[0]


def validate_local_secret_directory(info: os.stat_result, path: Path) -> None:
    if not stat.S_ISDIR(info.st_mode):
        fail(f"local fallback parent is not a directory: {path}")
    if info.st_uid not in {0, os.geteuid()} or stat.S_IMODE(info.st_mode) & 0o022:
        fail(f"local fallback parent has unsafe ownership or permissions: {path}")


def validate_local_secret_file(info: os.stat_result, path: Path) -> None:
    if not stat.S_ISREG(info.st_mode):
        fail(f"local fallback must be a regular file: {path}")
    if (
        info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
    ):
        fail(
            f"local fallback must be user-owned, mode 0600, and not hard-linked: {path}"
        )
    if info.st_size < 0 or info.st_size > MAX_LOCAL_SECRET_FILE:
        fail(f"local fallback exceeds the safety limit: {path}")


def local_secret_file_bytes(path: Path, secret_path: str) -> bytes:
    parts = path.parts
    home_parts = default_local_secret_path(secret_path).parent.parent.parent.parts
    if parts[: len(home_parts)] != home_parts:
        fail("local fallback path is outside HOME", 2)

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(path.anchor, directory_flags)
    try:
        for index, component in enumerate(parts[1:-1], start=1):
            component_path = Path(*parts[: index + 1])
            try:
                child = os.open(component, directory_flags, dir_fd=descriptor)
            except OSError:
                fail(f"local fallback parent is missing or unsafe: {component_path}")
            os.close(descriptor)
            descriptor = child
            if index >= len(home_parts) - 1:
                validate_local_secret_directory(os.fstat(descriptor), component_path)

        try:
            file_descriptor = os.open(parts[-1], file_flags, dir_fd=descriptor)
        except FileNotFoundError:
            fail(f"local fallback file does not exist: {path}")
        except OSError:
            fail(f"local fallback file is unsafe: {path}")
        try:
            before = os.fstat(file_descriptor)
            validate_local_secret_file(before, path)
            payload = bytearray()
            while len(payload) <= MAX_LOCAL_SECRET_FILE:
                chunk = os.read(
                    file_descriptor,
                    min(64 * 1024, MAX_LOCAL_SECRET_FILE + 1 - len(payload)),
                )
                if not chunk:
                    break
                payload.extend(chunk)
            after = os.fstat(file_descriptor)
            validate_local_secret_file(after, path)
            stable_fields = (
                "st_dev",
                "st_ino",
                "st_mode",
                "st_uid",
                "st_nlink",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
            if (
                len(payload) > MAX_LOCAL_SECRET_FILE
                or len(payload) != after.st_size
                or any(
                    getattr(before, field) != getattr(after, field)
                    for field in stable_fields
                )
            ):
                fail(f"local fallback changed while being read: {path}")
            return bytes(payload)
        finally:
            os.close(file_descriptor)
    finally:
        os.close(descriptor)


def parse_local_secrets(secret_path: str) -> dict[str, str]:
    descriptor = LOCAL_SECRET_DESCRIPTORS.get(secret_path)
    if descriptor is None:
        fail("Infisical runtime authentication is required for the selected path")
    path = default_local_secret_path(secret_path)
    payload = local_secret_file_bytes(path, secret_path)
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        fail(f"local fallback is not valid UTF-8: {path}")
    if "\x00" in text or "\r" in text:
        fail(f"local fallback contains unsupported control characters: {path}")

    approved = {key for key, key_path in KEY_PATHS.items() if key_path == secret_path}
    secrets: dict[str, str] = {}
    for line in text.split("\n"):
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            fail(f"local fallback contains a malformed line: {path}")
        key, value = line.split("=", 1)
        if key not in approved:
            if ENV_KEY_PATTERN.fullmatch(key) is not None:
                fail(f"local fallback contains unapproved key {key}: {path}")
            fail(f"local fallback contains an invalid key: {path}")
        if key in secrets:
            fail(f"local fallback contains duplicate key {key}: {path}")
        if not value:
            fail(f"local fallback value is empty for key {key}: {path}")
        if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
            fail(
                f"local fallback value contains control characters for key {key}: {path}"
            )
        if len(value) > MAX_SECRET:
            fail(f"local fallback value exceeds the safety limit for key {key}: {path}")
        if placeholder_secret(value, ""):
            fail(f"local fallback placeholder is blocked for key {key}: {path}")
        secrets[key] = value

    required = descriptor[1]
    missing = sorted(required - secrets.keys())
    if missing:
        fail(f"local fallback is missing required key {missing[0]}: {path}")
    return secrets


def local_secrets(paths: list[str]) -> dict[str, str]:
    unsupported = [path for path in paths if path not in LOCAL_SECRET_DESCRIPTORS]
    if unsupported:
        fail("Infisical runtime authentication is required for the selected path")
    merged: dict[str, str] = {}
    for path in dict.fromkeys(paths):
        selected = parse_local_secrets(path)
        if merged.keys() & selected.keys():
            fail("local fallback contains duplicate selected keys")
        merged.update(selected)
    return merged


def assert_no_symlink_components(path: Path) -> None:
    if not path.is_absolute():
        fail("metadata path must be absolute", 2)
    current = Path(path.anchor)
    for component in path.parts[1:]:
        current /= component
        if current.is_symlink():
            fail("metadata path must not contain symlinks")


def prepare_metadata_parent(path: Path) -> None:
    assert_no_symlink_components(path)
    parent = path.parent
    if not parent.is_dir():
        old_umask = os.umask(0o077)
        try:
            parent.mkdir(parents=True)
        finally:
            os.umask(old_umask)
        assert_no_symlink_components(path)
    info = parent.stat()
    if info.st_uid != os.getuid():
        fail("metadata directory must be owned by the current user")
    if stat.S_IMODE(info.st_mode) & 0o022:
        fail("metadata directory must not be group/world writable")


def validate_pending_operations(value: object) -> list[dict[str, str]]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_PENDING_OPERATIONS:
        fail("metadata pending operations schema is invalid")
    validated: list[dict[str, str]] = []
    identities: set[tuple[str, str, str]] = set()
    for item in value:
        if not isinstance(item, dict) or set(item) != {
            "environment",
            "path",
            "key",
            "operation",
            "approvalId",
        }:
            fail("metadata pending operations schema is invalid")
        if any(not isinstance(item.get(field), str) for field in item):
            fail("metadata pending operations schema is invalid")
        environment = item["environment"]
        path = item["path"]
        key = item["key"]
        operation = item["operation"]
        approval_id = item["approvalId"]
        if (
            environment not in {entry["slug"] for entry in ENVIRONMENTS}
            or KEY_PATHS.get(key) != path
            or operation not in {"create", "update"}
            or not 1 <= len(approval_id) <= MAX_APPROVAL_ID
            or APPROVAL_ID_PATTERN.fullmatch(approval_id) is None
        ):
            fail("metadata pending operations schema is invalid")
        identity = (environment, path, key)
        if identity in identities:
            fail("metadata pending operations schema is invalid")
        identities.add(identity)
        validated.append(
            {
                "environment": environment,
                "path": path,
                "key": key,
                "operation": operation,
                "approvalId": approval_id,
            }
        )
    return validated


def pending_operations(metadata: dict[str, object]) -> list[dict[str, str]]:
    return validate_pending_operations(metadata.get("pendingOperations"))


def validate_metadata_payload(payload: object) -> dict[str, object]:
    if not isinstance(payload, dict):
        fail("metadata schema is invalid")
    keys = set(payload)
    if not METADATA_KEYS <= keys <= METADATA_KEYS | OPTIONAL_METADATA_KEYS:
        fail("metadata schema is invalid")
    checks = (
        payload.get("schema_version") == 1,
        isinstance(payload.get("organization_id"), str)
        and IDENTIFIER_PATTERN.fullmatch(str(payload["organization_id"])) is not None,
        isinstance(payload.get("project_id"), str)
        and PROJECT_ID_PATTERN.fullmatch(str(payload["project_id"])) is not None,
        isinstance(payload.get("project_slug"), str)
        and SLUG_PATTERN.fullmatch(str(payload["project_slug"])) is not None,
        isinstance(payload.get("project_name"), str)
        and PROJECT_PATTERN.fullmatch(str(payload["project_name"])) is not None,
        payload.get("environments") == list(ENVIRONMENTS),
        payload.get("paths") == list(PATHS),
    )
    if not all(checks) or not isinstance(payload.get("domain"), str):
        fail("metadata schema is invalid")
    configurator_client_id = payload.get("configuratorClientId")
    if configurator_client_id is not None and (
        not isinstance(configurator_client_id, str)
        or IDENTIFIER_PATTERN.fullmatch(configurator_client_id) is None
    ):
        fail("metadata schema is invalid")
    validate_pending_operations(payload.get("pendingOperations"))
    payload["domain"] = normalize_domain(str(payload["domain"]))
    return payload


def load_metadata(path: Path) -> dict[str, object]:
    assert_no_symlink_components(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        fail("metadata file does not exist")
    if not stat.S_ISREG(info.st_mode):
        fail("metadata must be a regular file")
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        fail("metadata must be owned by the current user with mode 0600")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        fail("metadata schema is invalid")
    return validate_metadata_payload(payload)


@contextmanager
def metadata_write_lock(path: Path) -> Iterator[None]:
    prepare_metadata_parent(path)
    try:
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        fail("unable to lock metadata directory")
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    except OSError:
        fail("unable to lock metadata directory")
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def write_metadata_unlocked(path: Path, payload: dict[str, object]) -> None:
    encoded = (
        json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n"
    ).encode()
    descriptor = -1
    temporary: Path | None = None
    previous_handlers: dict[signal.Signals, object] = {}

    def cleanup_signal(signum: int, _frame: object) -> NoReturn:
        fail("metadata write was interrupted", 128 + signum)

    try:
        for selected_signal in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            previous_handlers[selected_signal] = signal.getsignal(selected_signal)
            signal.signal(selected_signal, cleanup_signal)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".infisical-metadata.", dir=path.parent
        )
        temporary = Path(temporary_name)
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = -1
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    except OSError:
        fail("unable to write metadata")
    finally:
        for selected_signal, handler in previous_handlers.items():
            signal.signal(selected_signal, handler)
        if descriptor >= 0:
            os.close(descriptor)
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_metadata(path: Path, payload: dict[str, object]) -> None:
    candidate = validate_metadata_payload(dict(payload))
    with metadata_write_lock(path):
        if path.exists():
            current = load_metadata(path)
            current_pending = pending_operations(current)
            if current_pending:
                candidate["pendingOperations"] = current_pending
            else:
                candidate.pop("pendingOperations", None)
        write_metadata_unlocked(path, candidate)


def matching_metadata_identity(
    left: dict[str, object], right: dict[str, object]
) -> bool:
    return all(
        left[field] == right[field]
        for field in (
            "organization_id",
            "project_id",
            "project_slug",
            "project_name",
            "domain",
        )
    )


def record_pending_operation_unlocked(
    path: Path,
    metadata: dict[str, object],
    environment: str,
    secret_path: str,
    key: str,
    operation: str,
    approval_id: str,
) -> None:
    current_pending: list[dict[str, str]] = []
    if path.exists():
        current = load_metadata(path)
        if not matching_metadata_identity(current, metadata):
            fail("metadata project identity changed during configuration")
        current_pending = pending_operations(current)
    identity = (environment, secret_path, key)
    if any(
        (item["environment"], item["path"], item["key"]) == identity
        for item in current_pending
    ):
        fail("secret already has a pending operation")
    candidate = {
        **metadata,
        "pendingOperations": [
            *current_pending,
            {
                "environment": environment,
                "path": secret_path,
                "key": key,
                "operation": operation,
                "approvalId": approval_id,
            },
        ],
    }
    candidate = validate_metadata_payload(candidate)
    write_metadata_unlocked(path, candidate)
    metadata.clear()
    metadata.update(candidate)


def remove_pending_operation_unlocked(
    path: Path,
    metadata: dict[str, object],
    environment: str,
    secret_path: str,
    key: str,
) -> None:
    current = load_metadata(path)
    if not matching_metadata_identity(current, metadata):
        fail("metadata project identity changed during configuration")
    identity = (environment, secret_path, key)
    current_pending = pending_operations(current)
    remaining = [
        item
        for item in current_pending
        if (item["environment"], item["path"], item["key"]) != identity
    ]
    if len(remaining) == len(current_pending):
        fail("pending operation was not found", 2)
    candidate = {**current, "pendingOperations": remaining}
    candidate = validate_metadata_payload(candidate)
    write_metadata_unlocked(path, candidate)
    metadata.clear()
    metadata.update(candidate)


def provider_environment(*, token: str | None = None) -> dict[str, str]:
    environment = os.environ.copy()
    environment.pop("INFISICAL_API_URL", None)
    environment.pop("INFISICAL_DOMAIN", None)
    environment.pop("INFISICAL_TOKEN", None)
    environment.pop("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID", None)
    environment.pop("INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET", None)
    environment.pop("INFISICAL_ORGANIZATION_ID", None)
    if token is not None:
        environment["INFISICAL_TOKEN"] = token
    return environment


def require_command(name: str) -> None:
    if shutil.which(name) is None:
        fail(f"required command is unavailable: {name}", 127)


def capture_command(arguments: list[str], environment: dict[str, str]) -> bytes:
    try:
        process = subprocess.Popen(
            arguments,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        fail("provider command could not be started")
    assert process.stdout is not None
    output = process.stdout.read(MAX_RESPONSE + 1)
    if len(output) > MAX_RESPONSE:
        process.kill()
        process.wait()
        fail("provider response exceeded the safety limit")
    status = process.wait()
    if status != 0:
        fail("provider command failed")
    return output


def read_tty_value(
    prompt: str,
    *,
    hidden: bool,
    limit: int,
    missing_message: str,
    invalid_message: str,
) -> str:
    try:
        descriptor = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        fail(missing_message)
    with os.fdopen(descriptor, "r+b", buffering=0) as terminal:
        if hidden:
            attributes = termios.tcgetattr(descriptor)
            hidden_attributes = attributes.copy()
            hidden_attributes[3] &= ~termios.ECHO
            try:
                termios.tcsetattr(descriptor, termios.TCSADRAIN, hidden_attributes)
                terminal.write(prompt.encode())
                value_bytes = terminal.readline(limit + 2)
            finally:
                try:
                    termios.tcsetattr(descriptor, termios.TCSADRAIN, attributes)
                finally:
                    terminal.write(b"\n")
        else:
            terminal.write(prompt.encode())
            value_bytes = terminal.readline(limit + 2)
    try:
        value = value_bytes.decode("utf-8", errors="strict")
    except UnicodeError:
        fail(invalid_message)
    value = value.removesuffix("\n").removesuffix("\r")
    if len(value) > limit:
        fail(invalid_message)
    return value


def prompt_tty(prompt: str, *, hidden: bool) -> str:
    kind = "Client Secret" if hidden else "Client ID"
    environment_name = (
        "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET"
        if hidden
        else "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID"
    )
    value = read_tty_value(
        prompt,
        hidden=hidden,
        limit=MAX_CLIENT_CREDENTIAL,
        missing_message=(
            f"Configurator {kind} is required through {environment_name} "
            "or an interactive TTY"
        ),
        invalid_message=f"Configurator {kind} is invalid",
    )
    if not value:
        fail(f"Configurator {kind} is invalid")
    return value


def prompt_batch_secret(environment: str, key: str, path: str) -> str:
    return read_tty_value(
        f"Secret value for key={key} env={environment} path={path} (empty skips): ",
        hidden=True,
        limit=MAX_SECRET,
        missing_message="interactive batch configuration requires a controlling TTY",
        invalid_message="secret value input is invalid",
    )


def universal_auth_token(domain: str, client_id: str, client_secret: str) -> str:
    require_command("infisical")
    environment = provider_environment()
    environment["INFISICAL_UNIVERSAL_AUTH_CLIENT_ID"] = client_id
    environment["INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET"] = client_secret
    output = capture_command(
        [
            "infisical",
            "login",
            "--domain",
            domain,
            "--method=universal-auth",
            "--plain",
            "--silent",
        ],
        environment,
    )
    try:
        token = output.decode("utf-8").strip()
    except UnicodeError:
        fail("Universal Auth returned an invalid token")
    return validate_token(token, "Universal Auth token")


def configurator_token(
    domain: str, metadata: dict[str, object] | None
) -> tuple[str, str | None]:
    metadata_client_id = (
        None if metadata is None else metadata.get("configuratorClientId")
    )
    if metadata_client_id is not None and not isinstance(metadata_client_id, str):
        fail("metadata schema is invalid")
    environment_client_id = os.environ.pop("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID", "")
    environment_client_secret = os.environ.pop(
        "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET", ""
    )
    existing = os.environ.pop("INFISICAL_TOKEN", "")
    if existing:
        return validate_token(existing), metadata_client_id

    client_id = metadata_client_id or environment_client_id
    if not client_id:
        client_id = prompt_tty("Configurator Client ID: ", hidden=False)
    if IDENTIFIER_PATTERN.fullmatch(client_id) is None:
        fail("Configurator Client ID is invalid")
    client_secret = environment_client_secret
    if not client_secret:
        client_secret = prompt_tty("Configurator Client Secret: ", hidden=True)
    token = universal_auth_token(domain, client_id, client_secret)
    client_secret = ""
    return token, client_id


class ApiClient:
    def __init__(self, domain: str, token: str):
        require_command("curl")
        self.domain = normalize_domain(domain)
        self.token = validate_token(token)

    def request(
        self, method: str, endpoint: str, body: dict[str, object] | None = None
    ) -> tuple[int, object]:
        request_body = b""
        if body is not None:
            try:
                request_body = json.dumps(body, separators=(",", ":")).encode()
            except (TypeError, ValueError, RecursionError):
                fail("request schema is invalid")
            if len(request_body) > MAX_REQUEST:
                fail("request exceeded the safety limit")
        arguments = [
            "curl",
            "--silent",
            "--connect-timeout",
            str(CURL_CONNECT_TIMEOUT_SECONDS),
            "--max-time",
            str(CURL_TOTAL_TIMEOUT_SECONDS),
            "--request",
            method,
            "--config",
            "-",
            "--output",
            "-",
            "--write-out",
            "\n%{http_code}",
        ]
        read_descriptor = -1
        write_descriptor = -1
        arguments.append(f"{self.domain}{endpoint}")
        config = (
            f'header = "Authorization: Bearer {self.token}"\n'
            'header = "Content-Type: application/json"\n'
        ).encode()
        process: subprocess.Popen[bytes] | None = None
        try:
            if body is not None:
                read_descriptor, write_descriptor = os.pipe()
                arguments[-1:-1] = ["--data-binary", f"@/dev/fd/{read_descriptor}"]
            process = subprocess.Popen(
                arguments,
                env=provider_environment(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                pass_fds=(() if read_descriptor < 0 else (read_descriptor,)),
            )
            if read_descriptor >= 0:
                os.close(read_descriptor)
                read_descriptor = -1
            assert process.stdin is not None
            process.stdin.write(config)
            process.stdin.close()
            if write_descriptor >= 0:
                view = memoryview(request_body)
                while view:
                    written = os.write(write_descriptor, view)
                    view = view[written:]
                os.close(write_descriptor)
                write_descriptor = -1
            assert process.stdout is not None
            output = process.stdout.read(MAX_RESPONSE + 1)
            if len(output) > MAX_RESPONSE:
                process.kill()
                process.wait()
                raise ProviderTransportError(
                    "provider response exceeded the safety limit"
                )
            status = process.wait()
        except OSError:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait()
            raise ProviderTransportError("provider request failed") from None
        finally:
            if read_descriptor >= 0:
                os.close(read_descriptor)
            if write_descriptor >= 0:
                os.close(write_descriptor)
        if status != 0:
            raise ProviderTransportError("provider request failed")
        try:
            response_body, status_text = output.rsplit(b"\n", 1)
            http_status = int(status_text)
        except (ValueError, UnboundLocalError):
            raise ProviderTransportError("provider request failed") from None
        try:
            response = json.loads(response_body)
        except (UnicodeError, ValueError, TypeError, RecursionError):
            raise ProviderSchemaError("provider response schema is invalid") from None
        if not isinstance(response, dict):
            raise ProviderSchemaError("provider response schema is invalid")
        return http_status, response

    def success(
        self, method: str, endpoint: str, body: dict[str, object] | None = None
    ) -> object:
        status, response = self.request(method, endpoint, body)
        if not 200 <= status < 300:
            fail("request was rejected")
        return response


def object_field(payload: object, field: str, message: str) -> dict[str, object]:
    if not isinstance(payload, dict) or not isinstance(payload.get(field), dict):
        fail(message)
    return payload[field]  # type: ignore[return-value]


def array_field(payload: object, field: str, message: str) -> list[object]:
    if not isinstance(payload, dict) or not isinstance(payload.get(field), list):
        fail(message)
    return payload[field]  # type: ignore[return-value]


def validate_project(project: object, expected_name: str) -> dict[str, object]:
    if not isinstance(project, dict):
        fail("project schema is invalid")
    project_id = project.get("id")
    slug = project.get("slug")
    organization_id = project.get("orgId")
    if (
        project.get("name") != expected_name
        or not isinstance(project_id, str)
        or PROJECT_ID_PATTERN.fullmatch(project_id) is None
        or not isinstance(slug, str)
        or SLUG_PATTERN.fullmatch(slug) is None
        or not isinstance(organization_id, str)
        or IDENTIFIER_PATTERN.fullmatch(organization_id) is None
    ):
        fail("project identity is invalid")
    return project


def bootstrap(args: argparse.Namespace) -> int:
    project_name = validate_project_name(args.project)
    domain = normalize_domain(
        args.domain or os.environ.get("INFISICAL_DOMAIN", CLOUD_DOMAIN)
    )
    metadata_path = (
        Path(args.metadata) if args.metadata else default_metadata_path(project_name)
    )
    existing: dict[str, object] | None = None
    if metadata_path.exists() or metadata_path.is_symlink():
        existing = load_metadata(metadata_path)
        if existing["project_name"] != project_name:
            fail("metadata project name does not match")
        if existing["domain"] != domain:
            fail("metadata domain does not match")
    else:
        prepare_metadata_parent(metadata_path)

    token, configurator_client_id = configurator_token(domain, existing)
    client = ApiClient(domain, token)
    projects_response = client.success("GET", "/api/v1/projects")
    projects = array_field(
        projects_response, "projects", "project list schema is invalid"
    )

    if existing is not None:
        matches = [
            item
            for item in projects
            if isinstance(item, dict) and item.get("id") == existing["project_id"]
        ]
        if len(matches) != 1:
            fail("metadata project is no longer uniquely discoverable")
        project = validate_project(matches[0], project_name)
        if (
            project["orgId"] != existing["organization_id"]
            or project["slug"] != existing["project_slug"]
        ):
            fail("metadata project identity does not match")
    else:
        matches = [
            item
            for item in projects
            if isinstance(item, dict) and item.get("name") == project_name
        ]
        if len(matches) > 1:
            fail("multiple exact-name projects were returned")
        if matches:
            project = validate_project(matches[0], project_name)
        else:
            created = client.success(
                "POST",
                "/api/v1/projects",
                {"projectName": project_name, "shouldCreateDefaultEnvs": False},
            )
            project = validate_project(
                object_field(created, "project", "project creation schema is invalid"),
                project_name,
            )

    project_id = str(project["id"])
    details = client.success("GET", f"/api/v1/projects/{quote(project_id, safe='')}")
    detailed_project = validate_project(
        object_field(details, "project", "project schema is invalid"), project_name
    )
    if any(
        detailed_project[field] != project[field] for field in ("id", "slug", "orgId")
    ):
        fail("project detail identity does not match")
    environments = array_field(
        detailed_project, "environments", "environment list schema is invalid"
    )
    missing_environments: list[dict[str, str]] = []
    for expected in ENVIRONMENTS:
        slug_matches = [
            item
            for item in environments
            if isinstance(item, dict) and item.get("slug") == expected["slug"]
        ]
        name_matches = [
            item
            for item in environments
            if isinstance(item, dict) and item.get("name") == expected["name"]
        ]
        if len(slug_matches) > 1 or len(name_matches) > 1:
            fail("duplicate environment identity was returned")
        if slug_matches:
            if (
                slug_matches[0].get("name") != expected["name"]
                or name_matches != slug_matches
            ):
                fail("environment name and slug do not match policy")
        elif name_matches:
            fail("environment name and slug do not match policy")
        else:
            missing_environments.append(expected)
    for expected in missing_environments:
        created = client.success(
            "POST",
            f"/api/v1/projects/{quote(project_id, safe='')}/environments",
            expected,
        )
        environment = object_field(
            created, "environment", "environment creation schema is invalid"
        )
        if (
            environment.get("name") != expected["name"]
            or environment.get("slug") != expected["slug"]
        ):
            fail("environment creation schema is invalid")

    missing_folders: list[tuple[str, str, str]] = []
    for expected in ENVIRONMENTS:
        slug = expected["slug"]
        root_query = urlencode(
            {"projectId": project_id, "environment": slug, "path": "/"}
        )
        root_folders = array_field(
            client.success("GET", f"/api/v2/folders?{root_query}"),
            "folders",
            "folder list schema is invalid",
        )
        packer_matches = [
            item
            for item in root_folders
            if isinstance(item, dict) and item.get("name") == "packer"
        ]
        if len(packer_matches) > 1:
            fail("duplicate packer folder was returned")
        if not packer_matches:
            missing_folders.append((slug, "/", "packer"))
            missing_folders.extend((slug, "/packer", Path(path).name) for path in PATHS)
            continue

        child_query = urlencode(
            {"projectId": project_id, "environment": slug, "path": "/packer"}
        )
        child_folders = array_field(
            client.success("GET", f"/api/v2/folders?{child_query}"),
            "folders",
            "folder list schema is invalid",
        )
        for folder_name in (Path(path).name for path in PATHS):
            matches = [
                item
                for item in child_folders
                if isinstance(item, dict) and item.get("name") == folder_name
            ]
            if len(matches) > 1:
                fail("duplicate child folder was returned")
            if not matches:
                missing_folders.append((slug, "/packer", folder_name))
    for environment, parent, name in missing_folders:
        created = client.success(
            "POST",
            "/api/v2/folders",
            {
                "projectId": project_id,
                "environment": environment,
                "name": name,
                "path": parent,
            },
        )
        folder = object_field(created, "folder", "folder creation schema is invalid")
        if folder.get("name") != name:
            fail("folder creation schema is invalid")

    metadata_payload = {
        "schema_version": 1,
        "organization_id": project["orgId"],
        "project_id": project_id,
        "project_slug": project["slug"],
        "project_name": project_name,
        "domain": domain,
        "environments": list(ENVIRONMENTS),
        "paths": list(PATHS),
    }
    if configurator_client_id is not None:
        metadata_payload["configuratorClientId"] = configurator_client_id
    if existing is not None and pending_operations(existing):
        metadata_payload["pendingOperations"] = pending_operations(existing)
    metadata = validate_metadata_payload(metadata_payload)
    verification_status = verify_health(
        client, metadata, emit_healthy_result=not args.dummy_secrets
    )
    if verification_status != 0:
        return verification_status
    if args.dummy_secrets:
        configure_status = configure_batch(
            client,
            metadata,
            metadata_path,
            tuple(environment["slug"] for environment in ENVIRONMENTS),
            GROUPS,
            "dummy",
        )
        if configure_status != 0:
            return configure_status
        print("result healthy")
    write_metadata(metadata_path, metadata)
    print(f"Infisical project metadata is ready at {metadata_path}")
    return 0


def read_secret_value(use_stdin: bool) -> str:
    if use_stdin:
        value = sys.stdin.read(MAX_SECRET + 1)
        if len(value) > MAX_SECRET:
            fail("secret value exceeded the safety limit", 2)
        if value.endswith("\n"):
            value = value[:-1]
            value = value.removesuffix("\r")
    else:
        if not sys.stdin.isatty():
            fail("use --stdin when standard input is not a terminal", 2)
        value = getpass.getpass("Secret value: ")
    if not value:
        fail("secret value must not be empty", 2)
    return value


def write_secret(args: argparse.Namespace) -> int:
    if args.environment not in {item["slug"] for item in ENVIRONMENTS}:
        fail("environment is not approved", 2)
    expected_path = KEY_PATHS.get(args.key)
    if expected_path is None:
        fail("secret key is not approved", 2)
    if args.path != expected_path:
        fail("secret key does not belong to the selected path", 2)
    metadata_path = Path(args.metadata)
    metadata = load_metadata(metadata_path)
    token, configurator_client_id = configurator_token(
        str(metadata["domain"]), metadata
    )
    client = ApiClient(str(metadata["domain"]), token)
    value = read_secret_value(args.stdin)
    with metadata_write_lock(metadata_path):
        current = load_metadata(metadata_path)
        if not matching_metadata_identity(current, metadata):
            value = ""
            fail("metadata project identity changed during configuration")
        metadata = current
        if (
            pending_operation(metadata, args.environment, args.path, args.key)
            is not None
        ):
            value = ""
            fail("secret has an operator-tracked pending operation", 3)
        if (
            configurator_client_id is not None
            and "configuratorClientId" not in metadata
        ):
            details = client.success(
                "GET",
                f"/api/v1/projects/{quote(str(metadata['project_id']), safe='')}",
            )
            project = validate_project(
                object_field(details, "project", "project schema is invalid"),
                str(metadata["project_name"]),
            )
            if any(
                project[field] != metadata[metadata_field]
                for field, metadata_field in (
                    ("id", "project_id"),
                    ("slug", "project_slug"),
                    ("orgId", "organization_id"),
                )
            ):
                value = ""
                fail("metadata project identity does not match")
            metadata = validate_metadata_payload(
                {**metadata, "configuratorClientId": configurator_client_id}
            )
            write_metadata_unlocked(metadata_path, metadata)
        query = urlencode(
            {
                "projectId": metadata["project_id"],
                "environment": args.environment,
                "secretPath": args.path,
                "viewSecretValue": "true",
                "expandSecretReferences": "false",
                "includeImports": "false",
            }
        )
        endpoint = f"/api/v4/secrets/{quote(args.key, safe='')}"
        lookup_status, lookup = client.request("GET", f"{endpoint}?{query}")
        existing_placeholder = False
        if lookup_status == 200:
            existing_secret = object_field(
                lookup, "secret", "secret lookup schema is invalid"
            )
            existing_value = existing_secret.get("secretValue")
            existing_comment = existing_secret.get("secretComment", "")
            if not isinstance(existing_value, str) or not isinstance(
                existing_comment, str
            ):
                value = ""
                fail("secret lookup schema is invalid")
            existing_placeholder = placeholder_secret(existing_value, existing_comment)
            method = "PATCH"
        elif lookup_status == 404:
            method = "POST"
        else:
            value = ""
            fail("secret lookup was rejected")
        request_body = {
            "projectId": metadata["project_id"],
            "environment": args.environment,
            "secretPath": args.path,
            "secretValue": value,
        }
        if method == "PATCH" and existing_placeholder:
            request_body["secretComment"] = ""
        status, response = client.request(method, endpoint, request_body)
        value = ""
        if not 200 <= status < 300 or not isinstance(response, dict):
            fail("secret write was rejected")
        approval_id = approval_identifier(response)
        if approval_id is not None:
            record_pending_operation_unlocked(
                metadata_path,
                metadata,
                args.environment,
                args.path,
                args.key,
                "update" if method == "PATCH" else "create",
                approval_id,
            )
            print("Infisical secret write is pending approval.", file=sys.stderr)
            return 3
        if not isinstance(response.get("secret"), dict):
            fail("secret write schema is invalid")
        print("Infisical secret was written successfully.")
        return 0


def key_group(key: str, path: str) -> str:
    if key.startswith("PKR_VAR_communicator_proxy_"):
        return "proxy"
    return Path(path).name


def selected_values(requested: list[str], approved: tuple[str, ...]) -> tuple[str, ...]:
    selected = set(requested) if requested else set(approved)
    return tuple(value for value in approved if value in selected)


def placeholder_secret(value: str, comment: str) -> bool:
    return value.startswith(PLACEHOLDER_PREFIX) or PLACEHOLDER_COMMENT in comment


def dummy_secret_value(key: str) -> str:
    suffix = secure_random.token_urlsafe(32)
    if key == "PKR_VAR_vsphere_username":
        return f"{PLACEHOLDER_PREFIX}administrator@vsphere.local_{suffix}"
    return f"{PLACEHOLDER_PREFIX}{suffix}"


def pending_operation(
    metadata: dict[str, object], environment: str, path: str, key: str
) -> dict[str, str] | None:
    return next(
        (
            item
            for item in pending_operations(metadata)
            if item["environment"] == environment
            and item["path"] == path
            and item["key"] == key
        ),
        None,
    )


def lookup_batch_secret(
    client: ApiClient,
    metadata: dict[str, object],
    environment: str,
    key: str,
    path: str,
) -> str:
    query = urlencode(
        {
            "projectId": metadata["project_id"],
            "environment": environment,
            "secretPath": path,
            "viewSecretValue": "true",
            "expandSecretReferences": "false",
            "includeImports": "false",
        }
    )
    endpoint = f"/api/v4/secrets/{quote(key, safe='')}"
    status, response = client.request("GET", f"{endpoint}?{query}")
    if status == 404:
        return "missing"
    if status != 200:
        fail("secret lookup was rejected")
    if not isinstance(response, dict):
        fail("secret lookup schema is invalid")
    secret = response.get("secret")
    if not isinstance(secret, dict):
        fail("secret lookup schema is invalid")
    value = secret.get("secretValue")
    comment = secret.get("secretComment", "")
    if not isinstance(value, str) or not isinstance(comment, str):
        fail("secret lookup schema is invalid")
    return "placeholder" if placeholder_secret(value, comment) else "configured"


def approval_identifier(response: dict[str, object]) -> str | None:
    approval = response.get("approval")
    if approval is None:
        return None
    if not isinstance(approval, dict):
        fail("secret approval schema is invalid")
    approval_id = approval.get("id")
    if (
        not isinstance(approval_id, str)
        or not 1 <= len(approval_id) <= MAX_APPROVAL_ID
        or APPROVAL_ID_PATTERN.fullmatch(approval_id) is None
    ):
        fail("secret approval schema is invalid")
    return approval_id


def submit_batch_secret(
    client: ApiClient,
    metadata: dict[str, object],
    environment: str,
    key: str,
    path: str,
    value: str,
    *,
    create: bool,
    placeholder: bool,
) -> tuple[str, str | None]:
    endpoint = f"/api/v4/secrets/{quote(key, safe='')}"
    status, response = client.request(
        "POST" if create else "PATCH",
        endpoint,
        {
            "projectId": metadata["project_id"],
            "environment": environment,
            "secretPath": path,
            "secretValue": value,
            "secretComment": PLACEHOLDER_COMMENT if placeholder else "",
        },
    )
    if not 200 <= status < 300 or not isinstance(response, dict):
        fail("secret write was rejected")
    approval_id = approval_identifier(response)
    if approval_id is not None:
        return "pending", approval_id
    if not isinstance(response.get("secret"), dict):
        fail("secret write schema is invalid")
    return ("placeholder" if placeholder else "configured"), None


def configure_batch_locked(
    client: ApiClient,
    metadata: dict[str, object],
    metadata_path: Path,
    environments: tuple[str, ...],
    groups: tuple[str, ...],
    mode: str,
    *,
    replace_existing: bool = False,
) -> int:
    entries = [
        (environment, key, path)
        for environment in environments
        for key, path in KEY_PATHS.items()
        if key_group(key, path) in groups
    ]
    created = updated = skipped = pending = unresolved = 0
    for environment, key, path in entries:
        tracked_pending = pending_operation(metadata, environment, path, key)
        state = (
            "pending"
            if tracked_pending is not None
            else lookup_batch_secret(client, metadata, environment, key, path)
        )
        final_state = state
        if mode == "dummy":
            if state == "missing":
                value = dummy_secret_value(key)
                final_state, approval_id = submit_batch_secret(
                    client,
                    metadata,
                    environment,
                    key,
                    path,
                    value,
                    create=True,
                    placeholder=True,
                )
                value = ""
                if final_state == "pending":
                    assert approval_id is not None
                    record_pending_operation_unlocked(
                        metadata_path,
                        metadata,
                        environment,
                        path,
                        key,
                        "create",
                        approval_id,
                    )
                    pending += 1
                else:
                    created += 1
            elif state == "pending":
                pending += 1
                skipped += 1
            else:
                skipped += 1
        elif mode == "interactive":
            should_prompt = state in {"missing", "placeholder"} or (
                state == "configured" and replace_existing
            )
            if should_prompt:
                value = prompt_batch_secret(environment, key, path)
                if value:
                    final_state, approval_id = submit_batch_secret(
                        client,
                        metadata,
                        environment,
                        key,
                        path,
                        value,
                        create=state == "missing",
                        placeholder=False,
                    )
                    value = ""
                    if final_state == "pending":
                        assert approval_id is not None
                        record_pending_operation_unlocked(
                            metadata_path,
                            metadata,
                            environment,
                            path,
                            key,
                            "create" if state == "missing" else "update",
                            approval_id,
                        )
                        pending += 1
                    elif state == "missing":
                        created += 1
                    else:
                        updated += 1
                else:
                    skipped += 1
            else:
                skipped += 1
                if state == "pending":
                    pending += 1
        if final_state in {"missing", "placeholder", "pending"}:
            unresolved += 1
        print(f"secret env={environment} path={path} key={key} state={final_state}")

    print(
        f"configure mode={mode} selected={len(entries)} created={created} "
        f"updated={updated} skipped={skipped} pending={pending}"
    )
    if mode == "dummy":
        return 3 if pending else 0
    return 3 if unresolved else 0


def configure_batch(
    client: ApiClient,
    metadata: dict[str, object],
    metadata_path: Path,
    environments: tuple[str, ...],
    groups: tuple[str, ...],
    mode: str,
    *,
    replace_existing: bool = False,
) -> int:
    with metadata_write_lock(metadata_path):
        if metadata_path.exists():
            current = load_metadata(metadata_path)
            if not matching_metadata_identity(current, metadata):
                fail("metadata project identity changed during configuration")
            current_pending = pending_operations(current)
            if current_pending:
                metadata["pendingOperations"] = current_pending
            else:
                metadata.pop("pendingOperations", None)
        return configure_batch_locked(
            client,
            metadata,
            metadata_path,
            environments,
            groups,
            mode,
            replace_existing=replace_existing,
        )


def acknowledge_pending_operation(
    client: ApiClient,
    metadata: dict[str, object],
    metadata_path: Path,
    environment: str,
    path: str,
    key: str,
) -> int:
    with metadata_write_lock(metadata_path):
        current = load_metadata(metadata_path)
        if not matching_metadata_identity(current, metadata):
            fail("metadata project identity changed during configuration")
        if pending_operation(current, environment, path, key) is None:
            fail("pending operation was not found", 2)
        lookup_batch_secret(client, current, environment, key, path)
        remove_pending_operation_unlocked(
            metadata_path, current, environment, path, key
        )
    print(
        f"operator-confirmed pending resolution env={environment} path={path} key={key}"
    )
    return 0


def configure_operation(args: argparse.Namespace) -> int:
    if args.replace_existing and (args.dummy or args.check or args.acknowledge_pending):
        fail("--replace-existing is available only in interactive mode", 2)
    metadata_path = Path(args.metadata)
    metadata = load_metadata(metadata_path)
    if args.acknowledge_pending:
        if (
            len(args.environments) != 1
            or args.groups
            or args.path is None
            or args.key is None
            or KEY_PATHS.get(args.key) != args.path
        ):
            fail(
                "--acknowledge-pending requires exact --env, --path, and --key",
                2,
            )
    elif args.path is not None or args.key is not None:
        fail("--path and --key require --acknowledge-pending", 2)
    token, _configurator_client_id = configurator_token(
        str(metadata["domain"]), metadata
    )
    client = ApiClient(str(metadata["domain"]), token)
    if args.acknowledge_pending:
        return acknowledge_pending_operation(
            client,
            metadata,
            metadata_path,
            args.environments[0],
            args.path,
            args.key,
        )
    environments = selected_values(
        args.environments,
        tuple(environment["slug"] for environment in ENVIRONMENTS),
    )
    groups = selected_values(args.groups, GROUPS)
    mode = "dummy" if args.dummy else "check" if args.check else "interactive"
    return configure_batch(
        client,
        metadata,
        metadata_path,
        environments,
        groups,
        mode,
        replace_existing=args.replace_existing,
    )


def status_read(client: ApiClient, endpoint: str) -> object:
    try:
        status, response = client.request("GET", endpoint)
    except ProviderSchemaError:
        fail("status provider response schema is invalid", 6)
    except ProviderTransportError:
        fail("status provider read failed", 5)
    if not 200 <= status < 300:
        fail("status provider read failed", 5)
    return response


def status_array(payload: object, field: str) -> list[object]:
    if not isinstance(payload, dict):
        fail("status provider response schema is invalid", 6)
    value = payload.get(field)
    if not isinstance(value, list):
        fail("status provider response schema is invalid", 6)
    return value


def verify_health(
    client: ApiClient,
    metadata: dict[str, object],
    environment_slug: str | None = None,
    *,
    emit_healthy_result: bool = True,
) -> int:
    project_response = status_read(
        client,
        f"/api/v1/projects/{quote(str(metadata['project_id']), safe='')}",
    )
    if not isinstance(project_response, dict) or not isinstance(
        project_response.get("project"), dict
    ):
        fail("status provider response schema is invalid", 6)
    project = project_response["project"]
    project_fields = ("id", "name", "slug", "orgId")
    if any(not isinstance(project.get(field), str) for field in project_fields):
        fail("status provider response schema is invalid", 6)
    environments = status_array(project, "environments")
    for environment in environments:
        if (
            not isinstance(environment, dict)
            or not isinstance(environment.get("name"), str)
            or not isinstance(environment.get("slug"), str)
        ):
            fail("status provider response schema is invalid", 6)

    healthy = all(
        project[field] == metadata[metadata_field]
        for field, metadata_field in (
            ("id", "project_id"),
            ("name", "project_name"),
            ("slug", "project_slug"),
            ("orgId", "organization_id"),
        )
    )
    print(
        f"project name={metadata['project_name']} slug={metadata['project_slug']} "
        f"status={'present' if healthy else 'drift'}"
    )

    expected_environments = [
        environment
        for environment in ENVIRONMENTS
        if environment_slug is None or environment["slug"] == environment_slug
    ]
    for expected in expected_environments:
        slug_matches = [
            environment
            for environment in environments
            if environment["slug"] == expected["slug"]
        ]
        name_matches = [
            environment
            for environment in environments
            if environment["name"] == expected["name"]
        ]
        environment_healthy = (
            len(slug_matches) == 1
            and len(name_matches) == 1
            and slug_matches == name_matches
        )
        healthy = healthy and environment_healthy
        print(
            f"environment slug={expected['slug']} name={expected['name']} "
            f"status={'present' if environment_healthy else 'missing'}"
        )

        root_query = urlencode(
            {
                "projectId": metadata["project_id"],
                "environment": expected["slug"],
                "path": "/",
            }
        )
        root_folders = status_array(
            status_read(client, f"/api/v2/folders?{root_query}"), "folders"
        )
        for folder in root_folders:
            if not isinstance(folder, dict) or not isinstance(folder.get("name"), str):
                fail("status provider response schema is invalid", 6)
        parent_present = sum(folder["name"] == "packer" for folder in root_folders) == 1
        child_folders: list[object] = []
        if parent_present:
            child_query = urlencode(
                {
                    "projectId": metadata["project_id"],
                    "environment": expected["slug"],
                    "path": "/packer",
                }
            )
            child_folders = status_array(
                status_read(client, f"/api/v2/folders?{child_query}"), "folders"
            )
            for folder in child_folders:
                if not isinstance(folder, dict) or not isinstance(
                    folder.get("name"), str
                ):
                    fail("status provider response schema is invalid", 6)
        for path in PATHS:
            folder_name = Path(path).name
            path_present = (
                parent_present
                and sum(folder["name"] == folder_name for folder in child_folders) == 1
            )
            healthy = healthy and path_present
            print(
                f"path env={expected['slug']} value={path} "
                f"status={'present' if path_present else 'missing'}"
            )

    if not healthy:
        print("result drift")
    elif emit_healthy_result:
        print("result healthy")
    return 0 if healthy else 3


def status_operation(args: argparse.Namespace) -> int:
    try:
        metadata = load_metadata(Path(args.metadata))
    except AutomationError as error:
        raise AutomationError(error.message, 6) from None
    try:
        token, _configurator_client_id = configurator_token(
            str(metadata["domain"]), metadata
        )
    except AutomationError as error:
        raise AutomationError(error.message, 4) from None
    try:
        client = ApiClient(str(metadata["domain"]), token)
    except AutomationError as error:
        if error.status != 127:
            raise
        fail("status provider read failed", 5)
    return verify_health(client, metadata, args.environment)


def runtime_token(domain: str) -> str:
    existing = os.environ.pop("INFISICAL_TOKEN", "")
    if existing:
        return validate_token(existing)
    client_id = os.environ.get("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID", "")
    client_secret = os.environ.get("INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET", "")
    if not client_id or not client_secret:
        fail("runtime Universal Auth credentials are required")
    token = universal_auth_token(domain, client_id, client_secret)
    os.environ.pop("INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET", None)
    os.environ.pop("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID", None)
    return token


def fetch_runtime_secrets(
    metadata: dict[str, object], environment_slug: str, paths: list[str], token: str
) -> dict[str, str]:
    provider = provider_environment(token=token)
    domain = str(metadata["domain"])
    fetched: dict[str, str] = {}
    placeholders: list[tuple[str, str]] = []
    for path in paths:
        output = capture_command(
            [
                "infisical",
                "export",
                "--domain",
                domain,
                "--format=json",
                f"--projectId={metadata['project_id']}",
                f"--env={environment_slug}",
                f"--path={path}",
                "--include-imports=false",
                "--secret-overriding=false",
            ],
            provider,
        )
        try:
            secrets = json.loads(output)
        except (UnicodeError, json.JSONDecodeError):
            fail("secret export returned malformed JSON")
        if not isinstance(secrets, list):
            fail("secret export schema is invalid")
        for item in secrets:
            if not isinstance(item, dict):
                fail("secret export schema is invalid")
            key = item.get("key")
            value = item.get("value")
            if (
                not isinstance(key, str)
                or ENV_KEY_PATTERN.fullmatch(key) is None
                or KEY_PATHS.get(key) != path
                or not isinstance(value, str)
            ):
                fail("secret export contains an unapproved entry")
            if key in fetched:
                fail("secret export contains duplicate keys")
            fetched[key] = value
            if placeholder_secret(value, ""):
                placeholders.append((key, path))
    if placeholders:
        contexts = ", ".join(f"key={key} path={path}" for key, path in placeholders)
        fail(f"placeholder secrets are blocked for env={environment_slug}: {contexts}")
    return fetched


def run_target(args: argparse.Namespace) -> NoReturn:
    if args.environment not in {item["slug"] for item in ENVIRONMENTS}:
        fail("environment is not approved", 2)
    if not args.paths or any(path not in PATHS for path in args.paths):
        fail("secret path is not approved", 2)
    if not args.command:
        fail("target command is required", 2)
    runtime_auth_supplied = any(name in os.environ for name in RUNTIME_AUTH_VARIABLES)
    if runtime_auth_supplied:
        metadata = load_metadata(Path(args.metadata))
        require_command("infisical")
        token = runtime_token(str(metadata["domain"]))
        secrets = fetch_runtime_secrets(metadata, args.environment, args.paths, token)
        token = ""
    else:
        secrets = local_secrets(args.paths)
    target_environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("INFISICAL_") and key not in KEY_PATHS
    }
    target_environment.update(secrets)
    os.execvpe(args.command[0], args.command, target_environment)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(add_help=False)
    subparsers = root.add_subparsers(dest="operation", required=True)

    bootstrap_parser = subparsers.add_parser("bootstrap")
    bootstrap_parser.add_argument("--project", required=True)
    bootstrap_parser.add_argument("--domain")
    bootstrap_parser.add_argument("--metadata")
    bootstrap_parser.add_argument("--dummy-secrets", action="store_true")

    write_parser = subparsers.add_parser("write")
    write_parser.add_argument("--metadata", required=True)
    write_parser.add_argument("--env", dest="environment", required=True)
    write_parser.add_argument("--path", required=True)
    write_parser.add_argument("--key", required=True)
    write_parser.add_argument("--stdin", action="store_true")

    run_parser = subparsers.add_parser("run")
    run_parser.add_argument("--metadata", required=True)
    run_parser.add_argument("--env", dest="environment", required=True)
    run_parser.add_argument("--path", dest="paths", action="append", default=[])
    run_parser.add_argument("command", nargs=argparse.REMAINDER)

    status_parser = subparsers.add_parser("status")
    status_parser.add_argument("--metadata", required=True)
    status_parser.add_argument(
        "--env",
        dest="environment",
        choices=[environment["slug"] for environment in ENVIRONMENTS],
    )

    configure_parser = subparsers.add_parser("configure")
    configure_parser.add_argument("--metadata", required=True)
    configure_parser.add_argument(
        "--env",
        dest="environments",
        action="append",
        default=[],
        choices=[environment["slug"] for environment in ENVIRONMENTS],
    )
    configure_parser.add_argument(
        "--group", action="append", dest="groups", default=[], choices=GROUPS
    )
    mode = configure_parser.add_mutually_exclusive_group()
    mode.add_argument("--dummy", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--acknowledge-pending", action="store_true")
    configure_parser.add_argument("--replace-existing", action="store_true")
    configure_parser.add_argument("--path")
    configure_parser.add_argument("--key")
    return root


def main() -> int:
    arguments = parser().parse_args()
    if arguments.operation == "bootstrap":
        return bootstrap(arguments)
    if arguments.operation == "write":
        return write_secret(arguments)
    if arguments.operation == "run":
        if arguments.command[:1] == ["--"]:
            arguments.command = arguments.command[1:]
        run_target(arguments)
    if arguments.operation == "status":
        return status_operation(arguments)
    if arguments.operation == "configure":
        return configure_operation(arguments)
    fail("unknown operation", 2)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AutomationError as error:
        print(f"infisical automation failed: {error.message}", file=sys.stderr)
        raise SystemExit(error.status) from None
