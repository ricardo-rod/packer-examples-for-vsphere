# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "PyYAML==6.0.2",
# ]
# ///

"""Create and validate a bounded, non-secret Packer profile."""

from __future__ import annotations

import argparse
import base64
import binascii
import ctypes
import ctypes.util
import errno
import fcntl
import json
import os
import re
import select
import signal
import stat
import sys
import termios
import unicodedata
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path
from typing import NoReturn

import yaml

DEFAULT_PROFILE_DIR = Path("/srv/iac/packer/config/profiles/shared")
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = 1
PROFILE_YAML_SCHEMA_VERSION = 2
PROFILE_MODE = 0o750
FILE_MODE = 0o600
MAX_VALUE_LENGTH = 4_096
MAX_FILE_BYTES = 65_536
MAX_PASSTHROUGH_BYTES = 1_048_576
MAX_YAML_EVENTS = 256
MAX_IMAGES_YAML_EVENTS = 512
MAX_IMAGE_CATALOG_ENTRIES = 128
MAX_PASSTHROUGH_FILES = 1_024
GENERATION_MARKER = ".packer-profile-generation"
ARTIFACT_PREFIX = ".packer-profile-configurator"
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
TOKEN = re.compile(r"^[0-9a-f]{32}$")
ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$")
HCL_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
DURATION = re.compile(r"^[1-9][0-9]*(?:s|m|h)$")
USERNAME = re.compile(r"^[a-z_][a-z0-9_-]{0,30}\$?$")
SSH_KEY_ALGORITHMS = {
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
}
SSH_ECDSA_CURVES = {
    "ecdsa-sha2-nistp256": (b"nistp256", 65),
    "ecdsa-sha2-nistp384": (b"nistp384", 97),
    "ecdsa-sha2-nistp521": (b"nistp521", 133),
}
MAX_SSH_KEY_BLOB_BYTES = 3_072
MAX_SSH_KEY_FIELD_BYTES = 2_048
STORAGE_FILENAME = "linux-storage.pkrvars.hcl"
STORAGE_SOURCE = REPOSITORY_ROOT / "builds/linux-storage.pkrvars.hcl.example"
STORAGE_ASSIGNMENTS = {
    "vm_disk_device",
    "vm_disk_use_swap",
    "vm_disk_partitions",
    "vm_disk_lvm",
}
STORAGE_REQUIRED_ASSIGNMENTS = STORAGE_ASSIGNMENTS - {"vm_disk_lvm"}
MAX_STORAGE_PARTITIONS = 64
MAX_STORAGE_VOLUME_GROUPS = 32
MAX_STORAGE_SIZE_MIB = 16 * 1024 * 1024

FORBIDDEN_EXACT = {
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
    "scc_code",
    "scc_email",
    "hcp_client_id",
    "hcp_client_secret",
    "hcp_project_id",
    "build_password",
    "build_password_encrypted",
}
FORBIDDEN_PARTS = (
    "activation_key",
    "credential",
    "license_key",
    "organization",
    "password",
    "private_key",
    "product_key",
    "secret",
    "token",
)
ISO_FIELDS = ("iso_datastore_path", "iso_content_library_item", "iso_file")


class ProfileError(Exception):
    """A safe user-facing profile error."""


class Cancelled(ProfileError):
    """Interactive configuration was cancelled."""


class PostCommitError(ProfileError):
    """Publication committed or the visible generation cannot be proven."""


class RollbackDurabilityError(ProfileError):
    """Publication was rolled back, but rollback durability is uncertain."""


class RollbackOutcome(Enum):
    RESTORED = auto()
    RESTORED_NOT_DURABLE = auto()


class JsonSafeLoader(yaml.SafeLoader):
    """SafeLoader restricted to JSON-compatible implicit scalar types."""


JsonSafeLoader.yaml_implicit_resolvers = {}
JsonSafeLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf")
)
JsonSafeLoader.add_implicit_resolver(
    "tag:yaml.org,2002:int", re.compile(r"^(?:0|-?[1-9][0-9]*)$"), list("-0123456789")
)
JsonSafeLoader.add_implicit_resolver(
    "tag:yaml.org,2002:null", re.compile(r"^null$"), ["n"]
)


def construct_unique_mapping(
    loader: JsonSafeLoader, node: yaml.MappingNode
) -> dict[str, object]:
    mapping: dict[str, object] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=False)
        if not isinstance(key, str):
            raise ProfileError("YAML keys must be strings")
        if key in mapping:
            raise ProfileError("YAML contains a duplicate key")
        mapping[key] = loader.construct_object(value_node, deep=False)
    return mapping


JsonSafeLoader.add_constructor("tag:yaml.org,2002:map", construct_unique_mapping)


class PublicationState(Enum):
    UNCHANGED = auto()
    PROVISIONAL = auto()
    ROLLED_BACK = auto()
    ROLLED_BACK_NOT_DURABLE = auto()
    UNCERTAIN = auto()
    COMMITTED = auto()


@dataclass(frozen=True)
class Field:
    filename: str
    name: str
    question: str | None
    kind: str = "string"
    required: bool = False
    default: object = ""


@dataclass(frozen=True)
class DirectoryIdentity:
    device: int
    inode: int
    mode: int
    owner: int
    links: int


@dataclass(frozen=True)
class ImageSource:
    image_id: str
    output_filename: str
    path: Path
    content: str


@dataclass(frozen=True)
class HclAssignment:
    name: str
    value: str
    value_start: int
    value_end: int


@dataclass(frozen=True)
class HclScanResult:
    assignments: tuple[HclAssignment, ...]
    top_level_blocks: frozenset[str]


@dataclass
class ProfileContext:
    parent_fd: int
    parent_guard_fd: int
    target_fd: int
    parent_identity: DirectoryIdentity
    target_identity: DirectoryIdentity | None
    parent_name: str | None
    target_name: str
    path: Path


FIELDS = (
    Field(
        "vsphere.pkrvars.hcl",
        "vsphere_endpoint",
        "Enter the FQDN of your vCenter Server instance",
        required=True,
    ),
    Field(
        "vsphere.pkrvars.hcl",
        "vsphere_insecure_connection",
        "Allow vSphere TLS connections without certificate verification",
        "bool",
        True,
        False,
    ),
    Field(
        "vsphere.pkrvars.hcl",
        "vsphere_datacenter",
        "Enter the vSphere datacenter name",
        required=True,
    ),
    Field(
        "vsphere.pkrvars.hcl",
        "vsphere_cluster",
        "Enter the vSphere cluster name",
    ),
    Field(
        "vsphere.pkrvars.hcl",
        "vsphere_host",
        "Enter the ESXi host FQDN or IP",
    ),
    Field(
        "vsphere.pkrvars.hcl",
        "vsphere_datastore",
        "Enter the datastore name for virtual machines",
        required=True,
    ),
    Field(
        "vsphere.pkrvars.hcl",
        "vsphere_network",
        "Enter the network name",
        required=True,
    ),
    Field("vsphere.pkrvars.hcl", "vsphere_folder", "Enter the folder name"),
    Field(
        "vsphere.pkrvars.hcl",
        "vsphere_resource_pool",
        "Enter the resource pool name",
    ),
    Field(
        "vsphere.pkrvars.hcl",
        "vsphere_set_host_for_datastore_uploads",
        "Set the selected host for datastore uploads",
        "bool",
        True,
        False,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_vm_version",
        "Enter the virtual hardware version",
        "int",
        True,
        21,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_tools_upgrade_policy",
        "Upgrade VMware Tools on guest power cycle",
        "bool",
        True,
        True,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_remove_cdrom",
        "Remove CD-ROM devices after the build",
        "bool",
        True,
        True,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_template_conversion",
        "Convert the completed virtual machine to a template",
        "bool",
        True,
        True,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_content_library_enabled",
        "Export the completed image to a vSphere Content Library",
        "bool",
        True,
        False,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_content_library",
        "Enter the content library name",
    ),
    Field(
        "common.pkrvars.hcl",
        "common_content_library_ovf",
        "Export an OVF item to the content library",
        "bool",
        True,
        True,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_content_library_destroy",
        "Destroy the source virtual machine after content library export",
        "bool",
        True,
        True,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_content_library_skip_export",
        "Skip exporting files before content library import",
        "bool",
        True,
        False,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_ovf_export_enabled",
        "Export the completed image to the local filesystem",
        "bool",
        True,
        False,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_ovf_export_overwrite",
        "Overwrite an existing local OVF export",
        "bool",
        True,
        True,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_ovf_export_image_files",
        "Include virtual disk image files in the local OVF export",
        "bool",
        True,
        True,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_iso_content_library_enabled",
        "Load installation media from a vSphere Content Library",
        "bool",
        True,
        False,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_iso_content_library",
        "Enter the ISO content library name",
    ),
    Field(
        "common.pkrvars.hcl",
        "common_iso_datastore",
        "Enter the datastore name for .iso files",
    ),
    Field(
        "common.pkrvars.hcl",
        "common_data_source",
        "Set the provisioning datasource",
        "choice:http,disk",
        True,
        "http",
    ),
    Field(
        "common.pkrvars.hcl",
        "common_http_ip",
        "Enter the optional HTTP server bind address",
    ),
    Field(
        "common.pkrvars.hcl",
        "common_http_port_min",
        "Enter the starting HTTP port",
        "int",
        True,
        8000,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_http_port_max",
        "Enter the ending HTTP port",
        "int",
        True,
        8099,
    ),
    Field(
        "common.pkrvars.hcl",
        "common_ip_wait_timeout",
        "Enter the IP wait timeout",
        "duration",
        True,
        "20m",
    ),
    Field(
        "common.pkrvars.hcl",
        "common_ip_settle_timeout",
        "Enter the IP address settle timeout",
        "duration",
        True,
        "5s",
    ),
    Field(
        "common.pkrvars.hcl",
        "common_shutdown_timeout",
        "Enter the virtual machine shutdown timeout",
        "duration",
        True,
        "15m",
    ),
    Field(
        "common.pkrvars.hcl",
        "common_hcp_packer_registry_enabled",
        "Publish build metadata to HCP Packer Registry",
        "bool",
        True,
        False,
    ),
    Field(
        "build.pkrvars.hcl",
        "build_username",
        "Enter the username for the build account",
        "username",
        True,
        "packer",
    ),
    Field(
        "build.pkrvars.hcl",
        "build_key",
        "Enter the PUBLIC SSH key for the build account",
        "public_key",
        True,
    ),
    Field(
        "ansible.pkrvars.hcl",
        "ansible_username",
        "Enter the username for the Ansible account",
        "username",
        True,
        "ansible",
    ),
    Field(
        "ansible.pkrvars.hcl",
        "ansible_key",
        "Enter the PUBLIC SSH key for the Ansible account",
        "public_key",
        True,
    ),
    Field(
        "proxy.pkrvars.hcl",
        "communicator_proxy_host",
        "Enter the FQDN/IP of the proxy",
    ),
    Field(
        "proxy.pkrvars.hcl",
        "communicator_proxy_port",
        "Enter the port for the proxy",
        "optional_int",
    ),
)
OPERATIONAL_FIELDS = (
    Field(
        "",
        "validation_lock_vm",
        None,
        required=True,
    ),
)

FILENAMES = (
    "vsphere.pkrvars.hcl",
    "common.pkrvars.hcl",
    "build.pkrvars.hcl",
    "ansible.pkrvars.hcl",
    "proxy.pkrvars.hcl",
    "network.pkrvars.hcl",
    "rhsm.pkrvars.hcl",
    "scc.pkrvars.hcl",
)
FIELDS_BY_FILE = {
    filename: tuple(field for field in FIELDS if field.filename == filename)
    for filename in FILENAMES
}
FIELDS_BY_NAME = {field.name: field for field in (*FIELDS, *OPERATIONAL_FIELDS)}
PUBLICATION_COMMITTED = False
PUBLICATION_STATE = PublicationState.UNCHANGED
HANDLED_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def fail(message: str, status: int = 2) -> NoReturn:
    print(f"packer profile failed: {message}", file=sys.stderr)
    raise SystemExit(status)


def signal_handler(_signum: int, _frame: object) -> NoReturn:
    if PUBLICATION_COMMITTED:
        raise PostCommitError("profile generation committed; interrupted after commit")
    if PUBLICATION_STATE is PublicationState.UNCERTAIN:
        raise PostCommitError(
            "interrupted while profile publication outcome was uncertain"
        )
    if PUBLICATION_STATE is PublicationState.ROLLED_BACK_NOT_DURABLE:
        raise RollbackDurabilityError(
            "interrupted after profile publication was rolled back; "
            "rollback durability could not be confirmed"
        )
    if PUBLICATION_STATE is PublicationState.ROLLED_BACK:
        raise Cancelled("cancelled after profile publication was rolled back")
    raise Cancelled("cancelled; no pending values were written")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Configure a shared non-secret Packer profile.",
    )
    parser.add_argument("--profile-dir", type=Path, default=DEFAULT_PROFILE_DIR)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--input-file", type=Path)
    parser.add_argument("--images-file", type=Path)
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--allow-insecure-vsphere", action="store_true")
    arguments = parser.parse_args()
    if arguments.check and (
        arguments.input_file is not None
        or arguments.yes
        or arguments.allow_insecure_vsphere
    ):
        parser.error("--check is incompatible with shared input and write flags")
    if arguments.input_file is None and (
        arguments.yes or arguments.allow_insecure_vsphere
    ):
        parser.error("--yes and --allow-insecure-vsphere require --input-file")
    if (
        arguments.images_file is not None
        and arguments.input_file is None
        and not arguments.check
    ):
        parser.error("--images-file requires --input-file for writes")
    return arguments


def validate_yaml_target(metadata: os.stat_result) -> None:
    if not stat.S_ISREG(metadata.st_mode):
        raise ProfileError("YAML input must be a regular file")
    if metadata.st_uid != os.getuid():
        raise ProfileError("YAML input must be owned by the current user")
    if metadata.st_nlink != 1:
        raise ProfileError("YAML input must not be hardlinked")
    if stat.S_IMODE(metadata.st_mode) != FILE_MODE:
        raise ProfileError("YAML input mode must be exactly 0600")


def read_yaml_input(path: Path, option: str = "--input-file") -> str:
    if path.suffix != ".yaml":
        raise ProfileError(f"{option} must end with .yaml")
    try:
        before = os.stat(path, follow_symlinks=False)
    except OSError:
        raise ProfileError("YAML input could not be opened safely") from None
    if stat.S_ISLNK(before.st_mode):
        raise ProfileError("YAML input must not be a symlink")
    validate_yaml_target(before)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise ProfileError("YAML input could not be opened safely") from None
    try:
        opened = os.fstat(descriptor)
        validate_yaml_target(opened)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ProfileError("YAML input changed during validation")
        if opened.st_size > MAX_FILE_BYTES:
            raise ProfileError("YAML input exceeds 64 KiB")
        payload = bytearray()
        while len(payload) <= MAX_FILE_BYTES:
            chunk = os.read(descriptor, min(8192, MAX_FILE_BYTES + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > MAX_FILE_BYTES:
            raise ProfileError("YAML input exceeds 64 KiB")
        return bytes(payload).decode("utf-8")
    except UnicodeDecodeError:
        raise ProfileError("YAML input must be valid UTF-8") from None
    finally:
        os.close(descriptor)


def validate_yaml_events(
    source: str,
    *,
    max_mapping_depth: int = 1,
    max_events: int = MAX_YAML_EVENTS,
) -> None:
    documents = 0
    mapping_depth = 0
    events = 0
    try:
        for event in yaml.parse(source, Loader=JsonSafeLoader):
            events += 1
            if events > max_events:
                raise ProfileError("YAML input is too complex")
            if isinstance(event, yaml.events.DocumentStartEvent):
                documents += 1
            if (
                isinstance(event, yaml.events.AliasEvent)
                or getattr(event, "anchor", None) is not None
            ):
                raise ProfileError("YAML anchors and aliases are not allowed")
            if getattr(event, "tag", None) is not None:
                raise ProfileError("explicit YAML tags are not allowed")
            if isinstance(event, yaml.events.SequenceStartEvent):
                raise ProfileError("nested YAML collections are not allowed")
            if isinstance(event, yaml.events.MappingStartEvent):
                mapping_depth += 1
                if mapping_depth > max_mapping_depth:
                    raise ProfileError("nested YAML collections are not allowed")
            elif isinstance(event, yaml.events.MappingEndEvent):
                mapping_depth -= 1
    except ProfileError:
        raise
    except yaml.YAMLError:
        raise ProfileError("YAML input is invalid") from None
    if documents != 1:
        raise ProfileError("YAML input must contain exactly one document")


def load_yaml_values(path: Path) -> dict[str, object]:
    source = read_yaml_input(path)
    validate_yaml_events(source)
    try:
        loaded = yaml.load(source, Loader=JsonSafeLoader)
    except ProfileError:
        raise
    except yaml.YAMLError:
        raise ProfileError("YAML input is invalid") from None
    if not isinstance(loaded, dict):
        raise ProfileError("YAML input must contain one top-level mapping")
    expected = {"schema_version", *FIELDS_BY_NAME}
    supplied = set(loaded)
    forbidden = sorted(name for name in supplied if forbidden_name(name))
    if forbidden:
        raise ProfileError("YAML input contains a forbidden key")
    unknown = supplied - expected
    if unknown:
        raise ProfileError("YAML input contains unknown keys")
    missing = expected - supplied
    if missing:
        raise ProfileError("YAML input is missing required keys")
    version = loaded.pop("schema_version")
    if isinstance(version, bool) or version != PROFILE_YAML_SCHEMA_VERSION:
        raise ProfileError("YAML schema_version must be 2")
    if loaded.get("communicator_proxy_port") is None:
        loaded["communicator_proxy_port"] = ""
    validate_values(loaded)
    return loaded


def validate_iso_coordinates(values: object) -> dict[str, str]:
    if not isinstance(values, dict) or set(values) != set(ISO_FIELDS):
        raise ProfileError("image entry must contain the exact ISO keys")
    result: dict[str, str] = {}
    for name in ISO_FIELDS:
        value = values[name]
        if (
            not isinstance(value, str)
            or not value
            or len(value.encode("utf-8")) > MAX_VALUE_LENGTH
            or unsafe_unicode(value)
        ):
            raise ProfileError(f"invalid image coordinate: {name}")
        result[name] = value
    datastore = result["iso_datastore_path"]
    segments = datastore.split("/")
    if (
        datastore.startswith("/")
        or datastore.endswith("/")
        or "\\" in datastore
        or any(
            not segment or segment in {".", ".."} or segment != segment.strip()
            for segment in segments
        )
    ):
        raise ProfileError("invalid image coordinate: iso_datastore_path")
    item = result["iso_content_library_item"]
    if "/" in item or "\\" in item or item in {".", ".."} or item != item.strip():
        raise ProfileError("invalid image coordinate: iso_content_library_item")
    iso_file = result["iso_file"]
    if (
        "/" in iso_file
        or "\\" in iso_file
        or iso_file in {".", ".."}
        or iso_file != iso_file.strip()
        or not iso_file.lower().endswith(".iso")
    ):
        raise ProfileError("invalid image coordinate: iso_file")
    return result


def load_images_yaml(
    path: Path, known_images: dict[str, ImageSource]
) -> dict[str, dict[str, str]]:
    source = read_yaml_input(path, "--images-file")
    validate_yaml_events(
        source,
        max_mapping_depth=3,
        max_events=MAX_IMAGES_YAML_EVENTS,
    )
    try:
        loaded = yaml.load(source, Loader=JsonSafeLoader)
    except ProfileError:
        raise
    except yaml.YAMLError:
        raise ProfileError("images YAML input is invalid") from None
    if not isinstance(loaded, dict) or set(loaded) != {"schema_version", "images"}:
        raise ProfileError("images YAML must contain exact top-level keys")
    version = loaded["schema_version"]
    if isinstance(version, bool) or version != SCHEMA_VERSION:
        raise ProfileError("images YAML schema_version must be 1")
    images = loaded["images"]
    if not isinstance(images, dict) or not images:
        raise ProfileError("images YAML must contain a nonempty images mapping")
    if len(images) > MAX_IMAGE_CATALOG_ENTRIES:
        raise ProfileError("images YAML contains too many image entries")
    unknown = set(images) - set(known_images)
    if unknown:
        raise ProfileError("images YAML contains an unknown image ID")
    return {
        image_id: validate_iso_coordinates(images[image_id])
        for image_id in sorted(images)
    }


def directory_identity(metadata: os.stat_result) -> DirectoryIdentity:
    return DirectoryIdentity(
        metadata.st_dev,
        metadata.st_ino,
        stat.S_IMODE(metadata.st_mode),
        metadata.st_uid,
        metadata.st_nlink,
    )


def validate_path_directory(metadata: os.stat_result) -> None:
    if not stat.S_ISDIR(metadata.st_mode):
        raise ProfileError("profile path must contain only directories")
    mode = stat.S_IMODE(metadata.st_mode)
    if mode & 0o022:
        trusted_sticky_directory = metadata.st_uid == 0 and bool(mode & stat.S_ISVTX)
        if not trusted_sticky_directory:
            raise ProfileError("profile path must not contain writable directories")
    if metadata.st_uid not in {0, os.getuid()}:
        raise ProfileError("profile path has unsafe ownership")


def validate_profile_directory(metadata: os.stat_result) -> None:
    if not stat.S_ISDIR(metadata.st_mode):
        raise ProfileError("profile target must be a directory")
    if metadata.st_uid != os.getuid():
        raise ProfileError("profile directory must be owned by the current user")
    if stat.S_IMODE(metadata.st_mode) != PROFILE_MODE:
        raise ProfileError("profile directory mode must be 0750")


def open_directory_at(parent_fd: int, name: str) -> tuple[int, os.stat_result]:
    before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if stat.S_ISLNK(before.st_mode):
        raise ProfileError("profile path must not contain symlinks")
    if not stat.S_ISDIR(before.st_mode):
        raise ProfileError("profile path must contain only directories")
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(name, flags, dir_fd=parent_fd)
    opened = os.fstat(descriptor)
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
        os.close(descriptor)
        raise ProfileError("directory changed during validation")
    return descriptor, opened


def acquire_profile(path: Path) -> ProfileContext:
    if not path.is_absolute():
        raise ProfileError("--profile-dir must be absolute")
    if ".." in path.parts:
        raise ProfileError("--profile-dir must not contain path traversal")
    if not SAFE_NAME.fullmatch(path.name):
        raise ProfileError("profile directory name is unsafe")

    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path.anchor, flags)
    guard_fd = -1
    target_fd = -1
    try:
        validate_path_directory(os.fstat(descriptor))
        parent_parts = path.parts[1:-1]
        parent_name = None
        for index, part in enumerate(parent_parts):
            child, metadata = open_directory_at(descriptor, part)
            try:
                validate_path_directory(metadata)
            except Exception:
                os.close(child)
                raise
            if index == len(parent_parts) - 1:
                guard_fd = os.dup(descriptor)
                parent_name = part
            os.close(descriptor)
            descriptor = child
        if guard_fd < 0:
            guard_fd = os.dup(descriptor)
        parent_metadata = os.fstat(descriptor)
        validate_path_directory(parent_metadata)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ProfileError("another profile configurator is active") from None

        parent_path = Path(os.readlink(f"/proc/self/fd/{descriptor}"))
        resolved = parent_path / path.name
        repository = REPOSITORY_ROOT.resolve(strict=True)
        try:
            if os.path.commonpath((str(resolved), str(repository))) == str(repository):
                raise ProfileError("profile directory must be outside the repository")
        except ValueError:
            pass

        target_identity = None
        try:
            target_fd, target_metadata = open_directory_at(descriptor, path.name)
        except FileNotFoundError:
            pass
        else:
            validate_profile_directory(target_metadata)
            target_identity = directory_identity(target_metadata)

        return ProfileContext(
            descriptor,
            guard_fd,
            target_fd,
            directory_identity(parent_metadata),
            target_identity,
            parent_name,
            path.name,
            resolved,
        )
    except Exception:
        if target_fd >= 0:
            os.close(target_fd)
        if guard_fd >= 0:
            os.close(guard_fd)
        os.close(descriptor)
        raise


def close_profile(context: ProfileContext) -> None:
    if context.target_fd >= 0:
        os.close(context.target_fd)
    os.close(context.parent_guard_fd)
    os.close(context.parent_fd)


def same_parent_identity(first: DirectoryIdentity, second: DirectoryIdentity) -> bool:
    return (
        first.device,
        first.inode,
        first.mode,
        first.owner,
    ) == (
        second.device,
        second.inode,
        second.mode,
        second.owner,
    )


def validate_stable_parent(context: ProfileContext) -> None:
    if not same_parent_identity(
        directory_identity(os.fstat(context.parent_fd)), context.parent_identity
    ):
        raise ProfileError("profile parent changed during configuration")
    if context.parent_name is None:
        guarded = os.fstat(context.parent_guard_fd)
    else:
        guarded = os.stat(
            context.parent_name,
            dir_fd=context.parent_guard_fd,
            follow_symlinks=False,
        )
    if not same_parent_identity(directory_identity(guarded), context.parent_identity):
        raise ProfileError("profile parent path changed during configuration")


def validate_stable_target(context: ProfileContext) -> None:
    try:
        metadata = os.stat(
            context.target_name,
            dir_fd=context.parent_fd,
            follow_symlinks=False,
        )
    except FileNotFoundError:
        if context.target_identity is not None:
            raise ProfileError("profile directory changed before commit") from None
        return
    if context.target_identity is None:
        raise ProfileError("profile directory appeared before commit")
    validate_profile_directory(metadata)
    if directory_identity(metadata) != context.target_identity:
        raise ProfileError("profile directory changed before commit")


def artifact_prefix(target_name: str, state: str) -> str:
    return f"{ARTIFACT_PREFIX}.{target_name}.{state}."


def artifact_token(target_name: str, state: str, entry: str) -> str | None:
    prefix = artifact_prefix(target_name, state)
    if not entry.startswith(prefix):
        return None
    token = entry.removeprefix(prefix)
    return token if TOKEN.fullmatch(token) else None


def forbidden_name(name: str) -> bool:
    lowered = name.lower().replace("-", "_")
    return (
        lowered in FORBIDDEN_EXACT
        or lowered.startswith(("pkr_var_", "hcp_"))
        or any(part in lowered for part in FORBIDDEN_PARTS)
    )


def validate_target(metadata: os.stat_result, filename: str) -> None:
    if not stat.S_ISREG(metadata.st_mode):
        raise ProfileError(f"unsafe target type for {filename}")
    if metadata.st_uid != os.getuid():
        raise ProfileError(f"unsafe ownership for {filename}")
    if metadata.st_nlink != 1:
        raise ProfileError(f"unsafe hardlink count for {filename}")
    if stat.S_IMODE(metadata.st_mode) != FILE_MODE:
        raise ProfileError(f"unsafe mode for {filename}; expected 0600")


def read_owned_file(directory_fd: int, filename: str) -> str | None:
    try:
        metadata = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    validate_target(metadata, filename)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(filename, flags, dir_fd=directory_fd)
    try:
        opened = os.fstat(descriptor)
        validate_target(opened, filename)
        if (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino):
            raise ProfileError(f"target changed during validation: {filename}")
        if opened.st_size > MAX_FILE_BYTES:
            raise ProfileError(f"generated file is too large: {filename}")
        payload = bytearray()
        while len(payload) <= MAX_FILE_BYTES:
            chunk = os.read(descriptor, min(8192, MAX_FILE_BYTES + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > MAX_FILE_BYTES:
            raise ProfileError(f"generated file is too large: {filename}")
        return bytes(payload).decode("utf-8")
    except UnicodeDecodeError:
        raise ProfileError(f"invalid generated file encoding: {filename}") from None
    finally:
        os.close(descriptor)


def header(filename: str) -> str:
    return f"# packer-profile-configurator schema={SCHEMA_VERSION} file={filename}"


def hcl_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    quoted = json.dumps(value, ensure_ascii=True)
    return quoted.replace("${", "$${").replace("%{", "%%{")


def validate_repository_component(path: Path, *, directory: bool) -> os.stat_result:
    try:
        metadata = os.lstat(path)
    except OSError:
        raise ProfileError("repository image source is unavailable") from None
    if stat.S_ISLNK(metadata.st_mode):
        raise ProfileError("repository image source must not use symlinks")
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected_type(metadata.st_mode):
        raise ProfileError("repository image source has an unsafe type")
    if metadata.st_uid != os.getuid():
        raise ProfileError("repository image source has unsafe ownership")
    if stat.S_IMODE(metadata.st_mode) & 0o022:
        raise ProfileError("repository image source has unsafe permissions")
    if not directory and (
        metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o644
    ):
        raise ProfileError("repository image source has unsafe metadata")
    return metadata


def read_repository_example(path: Path, root: Path) -> str:
    root = root.resolve(strict=True)
    try:
        relative = path.relative_to(root)
    except ValueError:
        raise ProfileError("repository image source escapes the repository") from None
    current = root
    for part in relative.parts[:-1]:
        current /= part
        validate_repository_component(current, directory=True)
    before = validate_repository_component(path, directory=False)
    if before.st_size > MAX_PASSTHROUGH_BYTES:
        raise ProfileError("repository image source is too large")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise ProfileError(
            "repository image source could not be opened safely"
        ) from None
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
            or opened.st_uid != os.getuid()
            or opened.st_nlink != 1
            or stat.S_IMODE(opened.st_mode) != 0o644
        ):
            raise ProfileError("repository image source changed during validation")
        payload = bytearray()
        while len(payload) <= MAX_PASSTHROUGH_BYTES:
            chunk = os.read(
                descriptor,
                min(8192, MAX_PASSTHROUGH_BYTES + 1 - len(payload)),
            )
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > MAX_PASSTHROUGH_BYTES:
            raise ProfileError("repository image source is too large")
        return bytes(payload).decode("utf-8")
    except UnicodeDecodeError:
        raise ProfileError("repository image source must be valid UTF-8") from None
    finally:
        os.close(descriptor)


def scan_hcl_string(content: str, start: int) -> tuple[int, str]:
    index = start + 1
    while index < len(content):
        character = content[index]
        if character in "\r\n":
            raise ProfileError("repository image source has an unterminated string")
        if character == "\\":
            index += 2
            if index > len(content):
                raise ProfileError("repository image source has a malformed escape")
            continue
        if character == '"':
            end = index + 1
            raw = content[start:end]
            try:
                value = json.loads(raw)
            except json.JSONDecodeError:
                raise ProfileError(
                    "repository image source has a malformed quoted string"
                ) from None
            if not isinstance(value, str):
                raise ProfileError(
                    "repository image source has an invalid quoted string"
                )
            return end, value
        index += 1
    raise ProfileError("repository image source has an unterminated string")


def scan_hcl_heredoc(content: str, start: int) -> int:
    marker = re.match(
        r"<<(?P<indent>-?)(?P<label>[A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n",
        content[start:],
    )
    if marker is None:
        raise ProfileError("repository image source has a malformed heredoc")
    indented = marker.group("indent") == "-"
    label = marker.group("label")
    index = start + marker.end()
    while index <= len(content):
        newline = content.find("\n", index)
        line_end = len(content) if newline < 0 else newline
        line = content[index:line_end].removesuffix("\r")
        terminator = line.strip(" \t") if indented else line
        if terminator == label:
            return len(content) if newline < 0 else newline + 1
        if newline < 0:
            break
        index = newline + 1
    raise ProfileError("repository image source has an unterminated heredoc")


def skip_hcl_trivia(content: str, start: int) -> int:
    index = start
    while index < len(content):
        if content[index] in " \t\r\n":
            index += 1
            continue
        if content[index] == "#" or content.startswith("//", index):
            newline = content.find("\n", index)
            index = len(content) if newline < 0 else newline + 1
            continue
        if content.startswith("/*", index):
            end = content.find("*/", index + 2)
            if end < 0:
                raise ProfileError(
                    "repository image source has an unterminated comment"
                )
            index = end + 2
            continue
        break
    return index


class StorageHCLParser:
    def __init__(self, content: str):
        self.content = content
        self.index = 0

    def invalid(self) -> NoReturn:
        raise ProfileError("storage HCL is invalid")

    def trivia(self) -> int:
        self.index = skip_hcl_trivia(self.content, self.index)
        return self.index

    def identifier(self) -> str:
        match = HCL_IDENTIFIER.match(self.content, self.index)
        if match is None:
            self.invalid()
        self.index = match.end()
        return match.group(0)

    def value(self, depth: int = 0) -> object:
        if depth > 8:
            self.invalid()
        self.trivia()
        if self.index >= len(self.content):
            self.invalid()
        character = self.content[self.index]
        if character == '"':
            start = self.index
            self.index, value = scan_hcl_string(self.content, self.index)
            raw = self.content[start : self.index]
            if hcl_value(value) != raw or "${" in value or "%{" in value:
                self.invalid()
            return value
        if character == "[":
            return self.sequence(depth + 1)
        if character == "{":
            return self.mapping(depth + 1)
        if self.content.startswith("true", self.index):
            self.index += 4
            return True
        if self.content.startswith("false", self.index):
            self.index += 5
            return False
        number = re.match(r"-?(?:0|[1-9][0-9]*)", self.content[self.index :])
        if number is not None:
            raw = number.group(0)
            self.index += len(raw)
            return int(raw)
        self.invalid()

    def separator(self, closing: str, value_end: int) -> bool:
        self.trivia()
        if self.index < len(self.content) and self.content[self.index] == closing:
            self.index += 1
            return True
        if self.index < len(self.content) and self.content[self.index] == ",":
            self.index += 1
            self.trivia()
            if self.index < len(self.content) and self.content[self.index] == closing:
                self.index += 1
                return True
            return False
        if "\n" not in self.content[value_end : self.index]:
            self.invalid()
        return False

    def sequence(self, depth: int) -> list[object]:
        self.index += 1
        values: list[object] = []
        self.trivia()
        if self.index < len(self.content) and self.content[self.index] == "]":
            self.index += 1
            return values
        while True:
            values.append(self.value(depth))
            value_end = self.index
            if self.separator("]", value_end):
                return values

    def mapping(self, depth: int) -> dict[str, object]:
        self.index += 1
        values: dict[str, object] = {}
        self.trivia()
        if self.index < len(self.content) and self.content[self.index] == "}":
            self.index += 1
            return values
        while True:
            name = self.identifier()
            if forbidden_name(name) or name in values:
                self.invalid()
            self.trivia()
            if self.index >= len(self.content) or self.content[self.index] not in "=:":
                self.invalid()
            self.index += 1
            values[name] = self.value(depth)
            value_end = self.index
            if self.separator("}", value_end):
                return values

    def parse(self) -> dict[str, object]:
        values: dict[str, object] = {}
        self.trivia()
        while self.index < len(self.content):
            name = self.identifier()
            if forbidden_name(name):
                raise ProfileError("storage HCL contains a forbidden assignment")
            if name not in STORAGE_ASSIGNMENTS or name in values:
                raise ProfileError(
                    "storage HCL contains an unknown or duplicate assignment"
                )
            self.trivia()
            if self.index >= len(self.content) or self.content[self.index] != "=":
                self.invalid()
            self.index += 1
            values[name] = self.value()
            value_end = self.index
            self.trivia()
            if (
                self.index < len(self.content)
                and "\n" not in self.content[value_end : self.index]
            ):
                self.invalid()
        return values


def storage_object(value: object, fields: set[str]) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != fields:
        raise ProfileError("storage HCL has an invalid object shape")
    return value


def storage_name(value: object, *, empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > 64:
        raise ProfileError("storage HCL has an invalid name")
    if value == "" and empty:
        return value
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", value):
        raise ProfileError("storage HCL has an invalid name")
    return value


def storage_size(value: object) -> int:
    if (
        type(value) is not int
        or value == 0
        or value < -1
        or value > MAX_STORAGE_SIZE_MIB
    ):
        raise ProfileError("storage HCL has an invalid size")
    return value


def storage_mount(value: object) -> tuple[str, str]:
    mount = storage_object(value, {"path", "options"})
    path, options = mount["path"], mount["options"]
    if not isinstance(path, str) or len(path) > 255:
        raise ProfileError("storage HCL has an invalid mount path")
    if path and (
        not path.startswith("/")
        or "//" in path
        or not re.fullmatch(r"/[A-Za-z0-9._/-]*", path)
        or any(component in {".", ".."} for component in path.split("/"))
    ):
        raise ProfileError("storage HCL has an invalid mount path")
    if (
        not isinstance(options, str)
        or len(options) > 255
        or not re.fullmatch(r"[A-Za-z0-9,._:=/-]*", options)
    ):
        raise ProfileError("storage HCL has invalid mount options")
    return path, options


def storage_format(value: object) -> tuple[str, str]:
    formatting = storage_object(value, {"label", "fstype"})
    label = storage_name(formatting["label"], empty=True)
    fstype = storage_name(formatting["fstype"], empty=True)
    return label, fstype


def validate_storage_partition(value: object, *, lvm: bool) -> tuple[str, int, str]:
    fields = {"name", "size", "format", "mount"}
    if not lvm:
        fields.add("volume_group")
    partition = storage_object(value, fields)
    name = storage_name(partition["name"])
    size = storage_size(partition["size"])
    storage_format(partition["format"])
    mount, _options = storage_mount(partition["mount"])
    if not lvm:
        storage_name(partition["volume_group"], empty=True)
    return name, size, mount


def validate_storage_partition_list(
    values: object, *, lvm: bool
) -> tuple[set[str], set[str]]:
    if (
        not isinstance(values, list)
        or not values
        or len(values) > MAX_STORAGE_PARTITIONS
    ):
        raise ProfileError("storage HCL has an invalid partition count")
    names: set[str] = set()
    mounts: set[str] = set()
    for index, value in enumerate(values):
        name, size, mount = validate_storage_partition(value, lvm=lvm)
        if name in names or (mount and mount in mounts):
            raise ProfileError("storage HCL has duplicate partition identity")
        if size == -1 and index != len(values) - 1:
            raise ProfileError("storage HCL has a non-final remaining-space partition")
        names.add(name)
        if mount:
            mounts.add(mount)
    return names, mounts


def validate_storage_hcl(content: str) -> dict[str, object]:
    if len(content.encode("utf-8")) > MAX_FILE_BYTES or "\x00" in content:
        raise ProfileError("storage HCL is too large or malformed")
    if "\r" in content.replace("\r\n", ""):
        raise ProfileError("storage HCL has ambiguous newlines")
    values = StorageHCLParser(content).parse()
    if not STORAGE_REQUIRED_ASSIGNMENTS.issubset(values):
        raise ProfileError("storage HCL is missing a required assignment")
    if (
        not isinstance(values["vm_disk_device"], str)
        or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", values["vm_disk_device"]
        )
        or type(values["vm_disk_use_swap"]) is not bool
    ):
        raise ProfileError("storage HCL has an invalid device or swap setting")
    _partition_names, mounts = validate_storage_partition_list(
        values["vm_disk_partitions"], lvm=False
    )
    groups = values.get("vm_disk_lvm", [])
    if not isinstance(groups, list) or len(groups) > MAX_STORAGE_VOLUME_GROUPS:
        raise ProfileError("storage HCL has an invalid volume group count")
    group_names: set[str] = set()
    group_mounts: set[str] = set()
    for group_value in groups:
        group = storage_object(group_value, {"name", "partitions"})
        group_name = storage_name(group["name"])
        if group_name in group_names:
            raise ProfileError("storage HCL has duplicate volume groups")
        group_names.add(group_name)
        _names, current_mounts = validate_storage_partition_list(
            group["partitions"], lvm=True
        )
        if mounts & current_mounts or group_mounts & current_mounts:
            raise ProfileError("storage HCL has duplicate mount paths")
        group_mounts.update(current_mounts)
    referenced_groups = {
        partition["volume_group"]
        for partition in values["vm_disk_partitions"]
        if partition["volume_group"]
    }
    if referenced_groups != group_names:
        raise ProfileError("storage HCL volume group references do not match")
    return values


def active_top_level_block(content: str, name: str, name_end: int) -> bool:
    index = skip_hcl_trivia(content, name_end)
    if name == "build":
        return index < len(content) and content[index] == "{"
    if name != "source":
        return False
    for _label in range(2):
        if index >= len(content) or content[index] != '"':
            return False
        index, _value = scan_hcl_string(content, index)
        index = skip_hcl_trivia(content, index)
    return index < len(content) and content[index] == "{"


def scan_hcl_document(
    content: str, *, inspect_assignments: bool = True
) -> HclScanResult:
    assignments: list[HclAssignment] = []
    top_level_blocks: set[str] = set()
    delimiters: list[str] = []
    line_has_token = False
    index = 0
    closing = {"{": "}", "[": "]", "(": ")"}
    while index < len(content):
        character = content[index]
        if character == "\n":
            line_has_token = False
            index += 1
            continue
        if character == "\r":
            if index + 1 >= len(content) or content[index + 1] != "\n":
                raise ProfileError("repository image source has ambiguous newlines")
            index += 1
            continue
        if character in " \t":
            index += 1
            continue
        if character == "#" or content.startswith("//", index):
            newline = content.find("\n", index)
            index = len(content) if newline < 0 else newline
            continue
        if content.startswith("/*", index):
            end = content.find("*/", index + 2)
            if end < 0:
                raise ProfileError(
                    "repository image source has an unterminated comment"
                )
            if "\n" in content[index : end + 2]:
                line_has_token = False
            index = end + 2
            continue
        if content.startswith("<<", index):
            index = scan_hcl_heredoc(content, index)
            line_has_token = False
            continue
        if character == '"':
            string_end, value = scan_hcl_string(content, index)
            equals = skip_hcl_trivia(content, string_end)
            if (
                inspect_assignments
                and equals < len(content)
                and content[equals] == "="
                and content[equals : equals + 2] not in {"==", "=>"}
                and forbidden_name(value)
            ):
                raise ProfileError(
                    "repository image source contains a forbidden assignment"
                )
            index = string_end
            line_has_token = True
            continue
        if character in closing:
            delimiters.append(closing[character])
            line_has_token = True
            index += 1
            continue
        if character in "}])":
            if not delimiters or delimiters.pop() != character:
                raise ProfileError("repository image source has unbalanced delimiters")
            line_has_token = True
            index += 1
            continue
        identifier = HCL_IDENTIFIER.match(content, index)
        if identifier is not None:
            name = identifier.group(0)
            name_end = identifier.end()
            if (
                not delimiters
                and not line_has_token
                and active_top_level_block(content, name, name_end)
            ):
                top_level_blocks.add(name)
            equals = skip_hcl_trivia(content, name_end)
            if (
                inspect_assignments
                and equals < len(content)
                and content[equals] == "="
                and content[equals : equals + 2] not in {"==", "=>"}
            ):
                if forbidden_name(name):
                    raise ProfileError(
                        "repository image source contains a forbidden assignment"
                    )
                if name in ISO_FIELDS:
                    if delimiters:
                        raise ProfileError(
                            "repository image source ISO assignment must be top-level"
                        )
                    value_start = equals + 1
                    while value_start < len(content) and content[value_start] in " \t":
                        value_start += 1
                    if value_start >= len(content) or content[value_start] != '"':
                        raise ProfileError(
                            "repository image source ISO assignment must be a scalar string"
                        )
                    value_end, value = scan_hcl_string(content, value_start)
                    raw = content[value_start:value_end]
                    if hcl_value(value) != raw:
                        raise ProfileError(
                            "repository image source ISO assignment is not canonical"
                        )
                    tail = value_end
                    while tail < len(content) and content[tail] in " \t":
                        tail += 1
                    if tail < len(content) and content[tail] not in "\r\n":
                        if content[tail] == "#" or content.startswith("//", tail):
                            newline = content.find("\n", tail)
                            tail = len(content) if newline < 0 else newline
                        else:
                            raise ProfileError(
                                "repository image source ISO assignment has trailing syntax"
                            )
                    assignments.append(
                        HclAssignment(name, value, value_start, value_end)
                    )
                    index = tail
                    line_has_token = True
                    continue
            index = name_end
            line_has_token = True
            continue
        line_has_token = True
        index += 1
    if delimiters:
        raise ProfileError("repository image source has unbalanced delimiters")
    return HclScanResult(tuple(assignments), frozenset(top_level_blocks))


def scan_hcl_assignments(content: str) -> tuple[HclAssignment, ...]:
    return scan_hcl_document(content).assignments


def transform_image_source(
    content: str, replacements: dict[str, str] | None = None
) -> tuple[str, dict[str, str]]:
    assignments = scan_hcl_assignments(content)
    found: dict[str, str] = {}
    for assignment in assignments:
        if assignment.name in found:
            raise ProfileError(
                "repository image source contains duplicate ISO assignments"
            )
        found[assignment.name] = assignment.value
    if set(found) != set(ISO_FIELDS):
        raise ProfileError("repository image source is missing exact ISO assignments")
    result = content
    if replacements is not None:
        for assignment in reversed(assignments):
            result = (
                result[: assignment.value_start]
                + hcl_value(replacements[assignment.name])
                + result[assignment.value_end :]
            )
    limit = MAX_FILE_BYTES if replacements is not None else MAX_PASSTHROUGH_BYTES
    if len(result.encode("utf-8")) > limit:
        raise ProfileError("generated image file is too large")
    return result, found


def discover_image_sources(
    repository_root: Path = REPOSITORY_ROOT,
) -> dict[str, ImageSource]:
    root = repository_root.resolve(strict=True)
    builds = root / "builds"
    validate_repository_component(builds, directory=True)
    sources: dict[str, ImageSource] = {}
    output_names: set[str] = set()
    source_parents: set[Path] = set()
    for path in sorted(builds.rglob("*.pkrvars.hcl.example")):
        if path.parent == builds:
            continue
        if path.parent in source_parents:
            raise ProfileError("repository image source is ambiguous")
        contexts = tuple(
            context
            for context in sorted(path.parent.glob("*.pkr.hcl"))
            if not context.name.startswith(("variables", "locals", "data", "plugins"))
        )
        context_blocks: set[str] = set()
        for context in contexts:
            context_content = read_repository_example(context, root)
            context_blocks.update(
                scan_hcl_document(
                    context_content, inspect_assignments=False
                ).top_level_blocks
            )
        if not {"source", "build"}.issubset(context_blocks):
            raise ProfileError("repository image source has no Packer context")
        relative_parent = path.parent.relative_to(builds)
        image_id = "-".join(relative_parent.parts)
        output_filename = f"{image_id}.pkrvars.hcl"
        if (
            not SAFE_NAME.fullmatch(image_id)
            or not SAFE_NAME.fullmatch(output_filename)
            or image_id in sources
            or output_filename in output_names
        ):
            raise ProfileError("repository image source identity is ambiguous")
        content = read_repository_example(path, root)
        transform_image_source(content)
        source_parents.add(path.parent)
        output_names.add(output_filename)
        sources[image_id] = ImageSource(image_id, output_filename, path, content)
    if not sources or len(sources) > MAX_IMAGE_CATALOG_ENTRIES:
        raise ProfileError("repository image source set is invalid")
    return dict(sorted(sources.items()))


def render_catalog_images(
    catalog: dict[str, dict[str, str]], sources: dict[str, ImageSource]
) -> dict[str, bytes]:
    rendered: dict[str, bytes] = {}
    for image_id in sorted(catalog):
        source = sources[image_id]
        content, _original = transform_image_source(source.content, catalog[image_id])
        _verified, values = transform_image_source(content)
        if values != catalog[image_id]:
            raise ProfileError("generated image file failed canonical verification")
        rendered[source.output_filename] = content.encode("utf-8")
    return rendered


def render_file(filename: str, values: dict[str, object]) -> str:
    fields = FIELDS_BY_FILE[filename]
    assignments = [
        (field.name, values[field.name])
        for field in fields
        if not (field.kind == "optional_int" and values.get(field.name, "") == "")
    ]
    lines = [
        header(filename),
        "# Non-secret values only. Managed by scripts/packer-profile-configure.",
    ]
    if assignments:
        width = max(len(name) for name, _value in assignments)
        lines.extend(
            f"{name.ljust(width)} = {hcl_value(value)}" for name, value in assignments
        )
    content = "\n".join(lines) + "\n"
    if len(content.encode("utf-8")) > MAX_FILE_BYTES:
        raise ProfileError(f"generated file is too large: {filename}")
    return content


def decode_value(field: Field, raw: str) -> object:
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        raise ProfileError(
            f"invalid generated HCL for safe field {field.name}"
        ) from None
    if field.kind in {"int", "optional_int"}:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ProfileError(f"invalid generated type for safe field {field.name}")
    elif field.kind == "bool":
        if not isinstance(value, bool):
            raise ProfileError(f"invalid generated type for safe field {field.name}")
    elif not isinstance(value, str):
        raise ProfileError(f"invalid generated type for safe field {field.name}")
    else:
        value = value.replace("$${", "${").replace("%%{", "%{")
    return validate_value(field, value)


def parse_owned_file(filename: str, content: str) -> dict[str, object]:
    lines = content.splitlines()
    if not lines or lines[0] != header(filename):
        raise ProfileError(f"missing tool-owned schema marker: {filename}")
    if (
        len(lines) < 2
        or lines[1]
        != "# Non-secret values only. Managed by scripts/packer-profile-configure."
    ):
        raise ProfileError(f"invalid tool-owned header: {filename}")
    values: dict[str, object] = {}
    allowed = {field.name for field in FIELDS_BY_FILE[filename]}
    for line in lines[2:]:
        match = ASSIGNMENT.fullmatch(line)
        if match is None:
            raise ProfileError(f"unsupported generated content: {filename}")
        name, raw = match.groups()
        if forbidden_name(name):
            raise ProfileError(f"forbidden assignment in {filename}")
        if name not in allowed or name in values:
            raise ProfileError(f"unknown or duplicate assignment in {filename}")
        values[name] = decode_value(FIELDS_BY_NAME[name], raw)
    required_assignments = {
        field.name for field in FIELDS_BY_FILE[filename] if field.kind != "optional_int"
    }
    if not required_assignments.issubset(values):
        raise ProfileError(f"missing generated assignment in {filename}")
    if render_file(filename, values) != content:
        raise ProfileError(f"non-canonical generated content: {filename}")
    return values


def unsafe_unicode(value: str) -> bool:
    if unicodedata.normalize("NFC", value) != value:
        return True
    for character in value:
        codepoint = ord(character)
        if unicodedata.category(character) in {"Cc", "Cf", "Cs", "Co", "Cn"}:
            return True
        if 0xFDD0 <= codepoint <= 0xFDEF or (codepoint & 0xFFFF) in {
            0xFFFE,
            0xFFFF,
        }:
            return True
    return False


def read_ssh_field(blob: bytes, offset: int) -> tuple[bytes, int]:
    if len(blob) - offset < 4:
        raise ValueError
    length = int.from_bytes(blob[offset : offset + 4], "big")
    offset += 4
    if length > MAX_SSH_KEY_FIELD_BYTES or length > len(blob) - offset:
        raise ValueError
    return blob[offset : offset + length], offset + length


def positive_ssh_mpint(value: bytes) -> int:
    if not value or value[0] & 0x80:
        raise ValueError
    if value[0] == 0:
        if len(value) == 1 or value[1] & 0x80 == 0:
            raise ValueError
        value = value[1:]
    number = int.from_bytes(value, "big")
    if number == 0:
        raise ValueError
    return number


def valid_ssh_public_key(value: str) -> bool:
    if unsafe_unicode(value):
        return False
    parts = value.split(" ", 2)
    if len(parts) < 2 or not parts[0] or not parts[1]:
        return False
    algorithm, encoded = parts[:2]
    if algorithm not in SSH_KEY_ALGORITHMS:
        return False
    if len(parts) == 3 and not parts[2]:
        return False
    try:
        blob = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return False
    if (
        not blob
        or len(blob) > MAX_SSH_KEY_BLOB_BYTES
        or base64.b64encode(blob).decode("ascii") != encoded
    ):
        return False
    try:
        wire_algorithm, offset = read_ssh_field(blob, 0)
        if wire_algorithm.decode("ascii") != algorithm:
            return False
        if algorithm == "ssh-ed25519":
            key, offset = read_ssh_field(blob, offset)
            if len(key) != 32:
                return False
        elif algorithm == "ssh-rsa":
            exponent_bytes, offset = read_ssh_field(blob, offset)
            modulus_bytes, offset = read_ssh_field(blob, offset)
            exponent = positive_ssh_mpint(exponent_bytes)
            modulus = positive_ssh_mpint(modulus_bytes)
            if exponent < 3 or exponent % 2 == 0 or exponent > 0x7FFFFFFF:
                return False
            if modulus.bit_length() < 2_048:
                return False
        elif algorithm in SSH_ECDSA_CURVES:
            curve, point_length = SSH_ECDSA_CURVES[algorithm]
            wire_curve, offset = read_ssh_field(blob, offset)
            point, offset = read_ssh_field(blob, offset)
            if wire_curve != curve or len(point) != point_length or point[0] != 4:
                return False
        else:
            key, offset = read_ssh_field(blob, offset)
            application_bytes, offset = read_ssh_field(blob, offset)
            if (
                len(key) != 32
                or not application_bytes
                or len(application_bytes) > 1_024
            ):
                return False
            application = application_bytes.decode("utf-8")
            if unsafe_unicode(application):
                return False
        return offset == len(blob)
    except (UnicodeDecodeError, ValueError):
        return False


def validate_value(field: Field, value: object) -> object:
    if isinstance(value, str):
        if len(value.encode("utf-8")) > MAX_VALUE_LENGTH or unsafe_unicode(value):
            raise ProfileError(f"invalid value for safe field {field.name}")
        if field.required and not value:
            raise ProfileError(f"safe field is required: {field.name}")
        if not value:
            return value
    if field.kind == "string" and not isinstance(value, str):
        raise ProfileError(f"safe field must be a string: {field.name}")
    if field.kind == "bool":
        if not isinstance(value, bool):
            raise ProfileError(f"safe field must be boolean: {field.name}")
    elif field.kind in {"int", "optional_int"}:
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 1 <= value <= 65535
        ):
            raise ProfileError(
                f"safe field must be an integer from 1 to 65535: {field.name}"
            )
    elif field.kind.startswith("choice:"):
        choices = field.kind.partition(":")[2].split(",")
        if value not in choices:
            raise ProfileError(f"invalid choice for safe field {field.name}")
    elif field.kind == "duration" and (
        not isinstance(value, str) or DURATION.fullmatch(value) is None
    ):
        raise ProfileError(f"invalid duration for safe field {field.name}")
    elif field.kind == "username" and (
        not isinstance(value, str) or USERNAME.fullmatch(value) is None
    ):
        raise ProfileError(f"invalid username for safe field {field.name}")
    elif field.kind == "public_key" and (
        not isinstance(value, str) or not valid_ssh_public_key(value)
    ):
        raise ProfileError(
            f"safe field must contain one OpenSSH public key: {field.name}"
        )
    return value


def validate_values(values: dict[str, object]) -> None:
    for field in FIELDS:
        value = values.get(field.name, field.default)
        validate_value(field, value)
    if "validation_lock_vm" in values:
        lock_vm = validate_value(
            FIELDS_BY_NAME["validation_lock_vm"], values["validation_lock_vm"]
        )
        if (
            not isinstance(lock_vm, str)
            or not lock_vm.startswith("/")
            or lock_vm != os.path.normpath(lock_vm)
            or len(lock_vm) > 1024
            or any(character in lock_vm for character in "*?[]\\\x00\r\n")
            or "//" in lock_vm
            or any(part in {".", ".."} for part in Path(lock_vm).parts)
        ):
            raise ProfileError("validation_lock_vm must be an exact inventory path")
    if not values.get("vsphere_cluster") and not values.get("vsphere_host"):
        raise ProfileError(
            "one safe topology field is required: vsphere_cluster or vsphere_host"
        )
    proxy_host = bool(values.get("communicator_proxy_host"))
    proxy_port = bool(values.get("communicator_proxy_port"))
    if proxy_host != proxy_port:
        raise ProfileError("safe proxy host and port must be set together")
    minimum = values.get(
        "common_http_port_min", FIELDS_BY_NAME["common_http_port_min"].default
    )
    maximum = values.get(
        "common_http_port_max", FIELDS_BY_NAME["common_http_port_max"].default
    )
    if int(minimum) > int(maximum):
        raise ProfileError("safe HTTP port range is reversed")
    content_library_enabled = values.get("common_content_library_enabled", False)
    content_library = bool(values.get("common_content_library"))
    if content_library != content_library_enabled:
        state = "set" if content_library_enabled else "blank"
        raise ProfileError(
            f"common_content_library must be {state} for the selected mode"
        )
    if values.get("common_template_conversion") and content_library_enabled:
        raise ProfileError(
            "common_template_conversion and common_content_library_enabled "
            "cannot both be true"
        )
    iso_library_enabled = values.get("common_iso_content_library_enabled", False)
    iso_library = bool(values.get("common_iso_content_library"))
    iso_datastore = bool(values.get("common_iso_datastore"))
    if iso_library_enabled:
        if not iso_library or iso_datastore:
            raise ProfileError(
                "ISO content library mode requires common_iso_content_library "
                "and a blank common_iso_datastore"
            )
    elif iso_library or not iso_datastore:
        raise ProfileError(
            "ISO datastore mode requires common_iso_datastore and a blank "
            "common_iso_content_library"
        )
    if values.get("common_data_source") == "disk":
        if values.get("common_http_ip"):
            raise ProfileError("common_http_ip must be blank for disk data source")
        if minimum != 8000 or maximum != 8099:
            raise ProfileError(
                "disk data source requires canonical HTTP ports 8000 through 8099"
            )


def read_generation_token(directory_fd: int, required: bool) -> str | None:
    content = read_owned_file(directory_fd, GENERATION_MARKER)
    if content is None:
        if required:
            raise ProfileError("profile generation marker is missing")
        return None
    match = re.fullmatch(r"schema=1 token=([0-9a-f]{32})\n", content)
    if match is None:
        raise ProfileError("profile generation marker is invalid")
    return match.group(1)


def validate_passthrough_target(metadata: os.stat_result, filename: str) -> None:
    if not stat.S_ISREG(metadata.st_mode):
        raise ProfileError(f"unsafe extra target type for {filename}")
    if metadata.st_uid != os.getuid() or metadata.st_nlink != 1:
        raise ProfileError(f"unsafe extra target ownership or links for {filename}")
    if stat.S_IMODE(metadata.st_mode) & 0o022:
        raise ProfileError(f"unsafe extra target mode for {filename}")
    if metadata.st_size > MAX_PASSTHROUGH_BYTES:
        raise ProfileError(f"extra target is too large: {filename}")


def open_passthrough(directory_fd: int, filename: str) -> tuple[int, os.stat_result]:
    metadata = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
    validate_passthrough_target(metadata, filename)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(filename, flags, dir_fd=directory_fd)
    opened = os.fstat(descriptor)
    if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
        metadata.st_dev,
        metadata.st_ino,
    ):
        os.close(descriptor)
        raise ProfileError(f"extra target changed during validation: {filename}")
    return descriptor, opened


def legacy_empty_storage_payload() -> bytes:
    return (
        f"{header(STORAGE_FILENAME)}\n"
        "# Non-secret values only. Managed by scripts/packer-profile-configure.\n"
    ).encode()


def read_storage_artifact(
    directory_fd: int, *, required: bool, allow_legacy: bool
) -> bytes | None:
    try:
        descriptor, metadata = open_passthrough(directory_fd, STORAGE_FILENAME)
    except FileNotFoundError:
        if required:
            raise ProfileError("required storage artifact is missing") from None
        return None
    try:
        if metadata.st_size > MAX_FILE_BYTES:
            raise ProfileError("storage HCL is too large")
        payload = bytearray()
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(descriptor, min(8192, remaining))
            if not chunk:
                raise ProfileError("storage artifact changed during validation")
            payload.extend(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise ProfileError("storage artifact changed during validation")
    finally:
        os.close(descriptor)
    result = bytes(payload)
    if result == legacy_empty_storage_payload():
        if allow_legacy:
            return result
        raise ProfileError("legacy empty storage artifact requires migration")
    try:
        content = result.decode("utf-8")
    except UnicodeDecodeError:
        raise ProfileError("storage HCL must be valid UTF-8") from None
    validate_storage_hcl(content)
    return result


def storage_seed_payload() -> bytes:
    content = read_repository_example(STORAGE_SOURCE, REPOSITORY_ROOT)
    validate_storage_hcl(content)
    return content.encode("utf-8")


def passthrough_files(directory_fd: int) -> tuple[str, ...]:
    extras = []
    for entry in os.listdir(directory_fd):
        if entry in FILENAMES or entry in {GENERATION_MARKER, STORAGE_FILENAME}:
            continue
        if entry.startswith((ARTIFACT_PREFIX, ".")):
            raise ProfileError(f"unknown tool-owned file: {entry}")
        descriptor, _metadata = open_passthrough(directory_fd, entry)
        try:
            marker = os.read(descriptor, 64)
        finally:
            os.close(descriptor)
        if marker.startswith(b"# packer-profile-configurator"):
            raise ProfileError(f"unknown tool-owned file: {entry}")
        extras.append(entry)
        if len(extras) > MAX_PASSTHROUGH_FILES:
            raise ProfileError("profile has too many passthrough files")
    return tuple(sorted(extras))


def load_profile(
    directory_fd: int, require_complete: bool
) -> tuple[dict[str, object], bool]:
    values: dict[str, object] = {}
    present = 0
    passthrough_files(directory_fd)
    for filename in FILENAMES:
        content = read_owned_file(directory_fd, filename)
        if content is None:
            continue
        present += 1
        values.update(parse_owned_file(filename, content))
    if present not in {0, len(FILENAMES)}:
        raise ProfileError("profile is partial; refusing an unsafe update")
    if require_complete and present != len(FILENAMES):
        raise ProfileError("profile is incomplete")
    if present:
        read_generation_token(directory_fd, required=True)
    elif read_generation_token(directory_fd, required=False) is not None:
        raise ProfileError("profile generation is incomplete")
    return values, present == len(FILENAMES)


def inspect_artifacts(context: ProfileContext) -> None:
    current_token = (
        read_generation_token(context.target_fd, required=False)
        if context.target_fd >= 0
        else None
    )
    for entry in os.listdir(context.parent_fd):
        staging_token = artifact_token(context.target_name, "staging", entry)
        old_token = artifact_token(context.target_name, "old", entry)
        if staging_token is None and old_token is None:
            if entry.startswith(f"{ARTIFACT_PREFIX}.{context.target_name}."):
                raise ProfileError("malformed profile generation artifact")
            continue
        try:
            descriptor, metadata = open_directory_at(context.parent_fd, entry)
        except OSError:
            raise ProfileError("unsafe profile generation artifact") from None
        try:
            validate_profile_directory(metadata)
            if staging_token is not None and current_token != staging_token:
                raise ProfileError("incomplete profile generation requires cleanup")
            validate_cleanup_entries(descriptor)
        finally:
            os.close(descriptor)


def write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def create_file(directory_fd: int, filename: str, payload: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(filename, flags, FILE_MODE, dir_fd=directory_fd)
    try:
        os.fchmod(descriptor, mode)
        write_all(descriptor, payload)
        os.fsync(descriptor)
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or metadata.st_nlink != 1
            or stat.S_IMODE(metadata.st_mode) != mode
            or metadata.st_size != len(payload)
        ):
            raise ProfileError(f"staged file verification failed: {filename}")
    finally:
        os.close(descriptor)


def copy_passthrough(source_fd: int, staging_fd: int, filename: str) -> None:
    source, metadata = open_passthrough(source_fd, filename)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        destination = os.open(filename, flags, FILE_MODE, dir_fd=staging_fd)
        try:
            mode = stat.S_IMODE(metadata.st_mode)
            os.fchmod(destination, mode)
            remaining = metadata.st_size
            while remaining:
                chunk = os.read(source, min(8192, remaining))
                if not chunk:
                    raise ProfileError(f"extra target changed during copy: {filename}")
                write_all(destination, chunk)
                remaining -= len(chunk)
            if os.read(source, 1):
                raise ProfileError(f"extra target changed during copy: {filename}")
            os.fsync(destination)
            copied = os.fstat(destination)
            if (
                copied.st_uid != os.getuid()
                or copied.st_nlink != 1
                or stat.S_IMODE(copied.st_mode) != mode
                or copied.st_size != metadata.st_size
            ):
                raise ProfileError(f"staged extra verification failed: {filename}")
        finally:
            os.close(destination)
    finally:
        os.close(source)


def validate_cleanup_entries(descriptor: int) -> tuple[str, ...]:
    entries = os.listdir(descriptor)
    if len(entries) > (
        len(FILENAMES) + 1 + MAX_PASSTHROUGH_FILES + MAX_IMAGE_CATALOG_ENTRIES + 1
    ):
        raise ProfileError("generation has too many files for cleanup")
    for entry in entries:
        item = os.stat(entry, dir_fd=descriptor, follow_symlinks=False)
        if (
            not stat.S_ISREG(item.st_mode)
            or item.st_uid != os.getuid()
            or item.st_nlink != 1
            or stat.S_IMODE(item.st_mode) & 0o022
        ):
            raise ProfileError("generation contains an unsafe cleanup entry")
    return tuple(entries)


def remove_generation(
    parent_fd: int,
    name: str,
    expected_identity: DirectoryIdentity,
) -> None:
    descriptor, metadata = open_directory_at(parent_fd, name)
    sync_error = None
    try:
        validate_profile_directory(metadata)
        if directory_identity(metadata) != expected_identity:
            raise ProfileError("generation changed before cleanup")
        entries = validate_cleanup_entries(descriptor)
        for entry in entries:
            os.unlink(entry, dir_fd=descriptor)
        try:
            os.fsync(descriptor)
        except OSError as error:
            sync_error = error
    finally:
        os.close(descriptor)
    os.rmdir(name, dir_fd=parent_fd)
    if sync_error is not None:
        raise sync_error


def renameat2(parent_fd: int, first: str, second: str, flags: int) -> None:
    library = ctypes.CDLL(None, use_errno=True)
    try:
        function = library.renameat2
    except AttributeError:
        raise ProfileError("atomic directory publication is unavailable") from None
    function.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    function.restype = ctypes.c_int
    result = function(
        parent_fd,
        os.fsencode(first),
        parent_fd,
        os.fsencode(second),
        flags,
    )
    if result == 0:
        return
    error = ctypes.get_errno()
    if error in {errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.ENOTSUP}:
        raise ProfileError("atomic directory publication is unavailable")
    raise OSError(error, os.strerror(error))


def rename_exchange(parent_fd: int, first: str, second: str) -> None:
    renameat2(parent_fd, first, second, 2)


def rename_noreplace(parent_fd: int, first: str, second: str) -> None:
    renameat2(parent_fd, first, second, 1)


OPEN_TTY = os.open
DUP_FD = os.dup
DUP2_FD = os.dup2
CLOSE_FD = os.close
GET_TERMINAL_ATTRIBUTES = termios.tcgetattr
SET_TERMINAL_ATTRIBUTES = termios.tcsetattr
FIND_LIBRARY = ctypes.util.find_library
LOAD_LIBRARY = ctypes.CDLL
INTEGER_IN_LIBRARY = ctypes.c_int.in_dll
CALLBACK_FACTORY = ctypes.CFUNCTYPE
COPY_POINTER = ctypes.string_at
WAIT_READABLE = select.select


def standard_input_fd() -> int:
    return sys.stdin.fileno()


def standard_output_fd() -> int:
    return sys.stdout.fileno()


def flush_standard_output() -> None:
    sys.stdout.flush()


def read_visible_line(prompt: str, initial: str = "") -> str:
    tty_fd = -1
    saved_stdin = -1
    saved_stdout = -1
    stdin_fd = -1
    stdout_fd = -1
    terminal_flags: list[object] | None = None
    line_editor: object | None = None
    catch_signals: object | None = None
    character_limit: object | None = None
    previous_catch_signals = 0
    previous_character_limit = 0
    catch_signals_changed = False
    character_limit_changed = False
    handler_installed = False
    stdin_redirected = False
    stdout_redirected = False
    complete = False
    encoded_value: bytes | None = None
    callback_error: BaseException | None = None
    primary_error: BaseException | None = None
    cleanup_error: BaseException | None = None
    value = ""

    try:
        try:
            tty_fd = OPEN_TTY("/dev/tty", os.O_RDWR | getattr(os, "O_NOCTTY", 0))
        except OSError:
            raise ProfileError("interactive mode requires a controlling TTY") from None
        terminal_flags = GET_TERMINAL_ATTRIBUTES(tty_fd)
        stdin_fd = standard_input_fd()
        stdout_fd = standard_output_fd()
        saved_stdin = DUP_FD(stdin_fd)
        saved_stdout = DUP_FD(stdout_fd)

        library_name = FIND_LIBRARY("readline")
        if library_name is None:
            raise ProfileError("interactive mode requires GNU readline")
        line_editor = LOAD_LIBRARY(library_name)
        line_editor.rl_insert_text.argtypes = [ctypes.c_char_p]
        line_editor.rl_insert_text.restype = ctypes.c_int
        line_editor.rl_redisplay.argtypes = []
        line_editor.rl_redisplay.restype = None
        line_editor.rl_callback_read_char.argtypes = []
        line_editor.rl_callback_read_char.restype = None
        line_editor.rl_callback_handler_remove.argtypes = []
        line_editor.rl_callback_handler_remove.restype = None
        catch_signals = INTEGER_IN_LIBRARY(line_editor, "rl_catch_signals")
        previous_catch_signals = catch_signals.value
        character_limit = INTEGER_IN_LIBRARY(line_editor, "rl_num_chars_to_read")
        previous_character_limit = character_limit.value
        standard_library = LOAD_LIBRARY(None)
        standard_library.free.argtypes = [ctypes.c_void_p]
        callback_type = CALLBACK_FACTORY(None, ctypes.c_void_p)
        line_editor.rl_callback_handler_install.argtypes = [
            ctypes.c_char_p,
            callback_type,
        ]
        line_editor.rl_callback_handler_install.restype = None

        @callback_type
        def line_ready(pointer: int | None) -> None:
            nonlocal callback_error, complete, encoded_value
            try:
                if pointer is not None:
                    encoded_value = COPY_POINTER(pointer)
            except BaseException as error:  # noqa: BLE001
                callback_error = error
            finally:
                if pointer is not None:
                    try:
                        standard_library.free(pointer)
                    except BaseException as error:  # noqa: BLE001
                        if callback_error is None:
                            callback_error = error
                complete = True

        flush_standard_output()
        stdin_redirected = True
        DUP2_FD(tty_fd, stdin_fd)
        stdout_redirected = True
        DUP2_FD(tty_fd, stdout_fd)
        catch_signals_changed = True
        catch_signals.value = 0
        character_limit_changed = True
        character_limit.value = MAX_VALUE_LENGTH + 1
        line_editor.rl_callback_handler_install(prompt.encode("utf-8"), line_ready)
        handler_installed = True
        line_editor.rl_insert_text(initial.encode("utf-8"))
        line_editor.rl_redisplay()
        while not complete:
            readable, _, _ = WAIT_READABLE([tty_fd], [], [], 0.1)
            if readable:
                line_editor.rl_callback_read_char()
        if callback_error is not None:
            raise ProfileError("terminal line editor failed") from callback_error
        if encoded_value is None:
            raise Cancelled("cancelled; no values were written")
        try:
            value = encoded_value.decode("utf-8")
        except UnicodeDecodeError:
            raise ProfileError("input must be valid UTF-8") from None
    except BaseException as error:  # noqa: BLE001
        primary_error = error
    finally:

        def cleanup(action: object) -> None:
            nonlocal cleanup_error
            try:
                action()
            except BaseException as error:  # noqa: BLE001
                if cleanup_error is None:
                    cleanup_error = error

        if handler_installed:
            cleanup(line_editor.rl_callback_handler_remove)
        if catch_signals_changed:
            cleanup(lambda: setattr(catch_signals, "value", previous_catch_signals))
        if character_limit_changed:
            cleanup(lambda: setattr(character_limit, "value", previous_character_limit))
        if stdout_redirected:
            cleanup(flush_standard_output)
        if terminal_flags is not None:
            cleanup(
                lambda: SET_TERMINAL_ATTRIBUTES(
                    tty_fd, termios.TCSAFLUSH, terminal_flags
                )
            )
        if stdin_redirected and saved_stdin >= 0:
            cleanup(lambda: DUP2_FD(saved_stdin, stdin_fd))
        if stdout_redirected and saved_stdout >= 0:
            cleanup(lambda: DUP2_FD(saved_stdout, stdout_fd))
        if saved_stdin >= 0:
            cleanup(lambda: CLOSE_FD(saved_stdin))
        if saved_stdout >= 0:
            cleanup(lambda: CLOSE_FD(saved_stdout))
        if tty_fd >= 0:
            cleanup(lambda: CLOSE_FD(tty_fd))

    if primary_error is not None:
        if isinstance(primary_error, ProfileError):
            raise primary_error
        raise ProfileError("terminal line editor failed") from primary_error
    if cleanup_error is not None:
        raise ProfileError("terminal restoration failed") from cleanup_error
    if len(value.encode("utf-8")) > MAX_VALUE_LENGTH:
        raise ProfileError("input is too long")
    return value


def tty_prompt(field: Field, current: object) -> object:
    if field.question is None:
        raise ProfileError(f"safe field has no interactive question: {field.name}")
    status = "required" if field.required else "optional"
    raw = read_visible_line(
        f"{field.question} ({field.name}) [{status}]: ", str(current)
    )
    if raw == "" and not field.required:
        value = ""
    elif field.kind == "bool":
        lowered = raw.lower()
        if lowered not in {"true", "false"}:
            raise ProfileError(f"safe field must be true or false: {field.name}")
        value = lowered == "true"
    elif field.kind in {"int", "optional_int"}:
        if not raw.isascii() or not raw.isdecimal():
            raise ProfileError(f"safe field must be an integer: {field.name}")
        value = int(raw)
    else:
        value = raw
    return validate_value(field, value)


def write_tty(text: str) -> None:
    try:
        tty_fd = os.open("/dev/tty", os.O_WRONLY | getattr(os, "O_NOCTTY", 0))
    except OSError:
        raise ProfileError("interactive mode requires a controlling TTY") from None
    payload = text.encode("utf-8")
    try:
        while payload:
            written = os.write(tty_fd, payload)
            if written <= 0:
                raise OSError(errno.EIO, "short terminal write")
            payload = payload[written:]
    finally:
        os.close(tty_fd)


def confirm_profile(
    values: dict[str, object],
    images: dict[str, dict[str, str]] | None = None,
) -> None:
    review = ["\nProfile review:"]
    for field in FIELDS:
        value = values[field.name]
        rendered = "<omitted>" if value == "" else hcl_value(value)
        review.append(f"{field.name} = {rendered}")
    if images:
        review.append("\nImage review:")
        for image_id in sorted(images):
            review.append(f"{image_id}:")
            for name in ISO_FIELDS:
                review.append(f"{name} = {hcl_value(images[image_id][name])}")
    write_tty("\n".join(review) + "\n")
    answer = read_visible_line("Write this profile? [y/N]: ")
    if answer.lower() not in {"y", "yes"}:
        raise Cancelled("cancelled; no values were written")


def collect_values(existing: dict[str, object]) -> dict[str, object]:
    values: dict[str, object] = {}
    for field in FIELDS:
        current = existing.get(field.name, field.default)
        values[field.name] = tty_prompt(field, current)
    validate_values(values)
    return values


def warn_insecure_vsphere() -> None:
    print(
        "\n*** WARNING: vSphere TLS certificate verification is DISABLED. ***\n",
        file=sys.stderr,
    )


def create_staging_generation(
    context: ProfileContext,
    values: dict[str, object],
    token: str,
    image_files: dict[str, bytes] | None = None,
) -> tuple[str, DirectoryIdentity]:
    staging_name = f"{artifact_prefix(context.target_name, 'staging')}{token}"
    rendered = {
        filename: render_file(filename, values).encode("utf-8")
        for filename in FILENAMES
    }
    image_files = image_files or {}
    if STORAGE_FILENAME in image_files:
        raise ProfileError("catalog conflicts with required storage artifact")
    existing_storage = (
        read_storage_artifact(context.target_fd, required=False, allow_legacy=True)
        if context.target_fd >= 0
        else None
    )
    seed_storage = (
        storage_seed_payload()
        if existing_storage is None
        or existing_storage == legacy_empty_storage_payload()
        else None
    )
    extras = passthrough_files(context.target_fd) if context.target_fd >= 0 else ()
    extras = tuple(filename for filename in extras if filename not in image_files)
    os.mkdir(staging_name, PROFILE_MODE, dir_fd=context.parent_fd)
    staging_fd = -1
    try:
        os.chmod(
            staging_name,
            PROFILE_MODE,
            dir_fd=context.parent_fd,
            follow_symlinks=False,
        )
        staging_fd, _metadata = open_directory_at(context.parent_fd, staging_name)
        os.fchmod(staging_fd, PROFILE_MODE)
        metadata = os.fstat(staging_fd)
        validate_profile_directory(metadata)
        identity = directory_identity(metadata)
        marker = f"schema={SCHEMA_VERSION} token={token}\n".encode()
        create_file(staging_fd, GENERATION_MARKER, marker, FILE_MODE)
        for filename in FILENAMES:
            create_file(staging_fd, filename, rendered[filename], FILE_MODE)
        for filename in sorted(image_files):
            create_file(staging_fd, filename, image_files[filename], FILE_MODE)
        if seed_storage is not None:
            create_file(staging_fd, STORAGE_FILENAME, seed_storage, FILE_MODE)
        else:
            copy_passthrough(context.target_fd, staging_fd, STORAGE_FILENAME)
        for filename in extras:
            copy_passthrough(context.target_fd, staging_fd, filename)
        os.fsync(staging_fd)
        read_storage_artifact(staging_fd, required=True, allow_legacy=False)
        staged_values, _exists = load_profile(staging_fd, require_complete=True)
        validate_values(staged_values)
        if read_generation_token(staging_fd, required=True) != token:
            raise ProfileError("staged generation identity is invalid")
        os.fsync(context.parent_fd)
        os.close(staging_fd)
        staging_fd = -1
        return staging_name, identity
    except Exception:
        if staging_fd >= 0:
            os.close(staging_fd)
        try:
            metadata = os.stat(
                staging_name,
                dir_fd=context.parent_fd,
                follow_symlinks=False,
            )
            remove_generation(
                context.parent_fd,
                staging_name,
                directory_identity(metadata),
            )
            os.fsync(context.parent_fd)
        except (FileNotFoundError, OSError, ProfileError):
            pass
        raise


def verify_committed_generation(
    context: ProfileContext,
    expected_identity: DirectoryIdentity,
    token: str,
) -> None:
    descriptor, metadata = open_directory_at(context.parent_fd, context.target_name)
    try:
        validate_profile_directory(metadata)
        if directory_identity(metadata) != expected_identity:
            raise PostCommitError("committed profile generation identity is invalid")
        values, _exists = load_profile(descriptor, require_complete=True)
        validate_values(values)
        read_storage_artifact(descriptor, required=True, allow_legacy=False)
        if read_generation_token(descriptor, required=True) != token:
            raise PostCommitError("committed profile generation marker is invalid")
    finally:
        os.close(descriptor)


def cleanup_old_generation(
    context: ProfileContext,
    staging_name: str,
    token: str,
) -> bool:
    if context.target_identity is None:
        return True
    old_name = f"{artifact_prefix(context.target_name, 'old')}{token}"
    cleanup_name = staging_name
    try:
        os.rename(
            staging_name,
            old_name,
            src_dir_fd=context.parent_fd,
            dst_dir_fd=context.parent_fd,
        )
        cleanup_name = old_name
        os.fsync(context.parent_fd)
    except OSError:
        pass
    try:
        remove_generation(context.parent_fd, cleanup_name, context.target_identity)
        os.fsync(context.parent_fd)
    except (FileNotFoundError, OSError, ProfileError):
        return False
    return True


def verify_exchange_result(
    context: ProfileContext,
    staging_name: str,
    staging_identity: DirectoryIdentity,
) -> None:
    validate_stable_parent(context)
    target = os.stat(
        context.target_name,
        dir_fd=context.parent_fd,
        follow_symlinks=False,
    )
    validate_profile_directory(target)
    if directory_identity(target) != staging_identity:
        raise ProfileError("new generation changed during publication")
    if context.target_identity is not None:
        previous = os.stat(
            staging_name,
            dir_fd=context.parent_fd,
            follow_symlinks=False,
        )
        validate_profile_directory(previous)
        if directory_identity(previous) != context.target_identity:
            raise ProfileError("profile directory changed during publication")


def rollback_provisional_publication(
    context: ProfileContext,
    staging_name: str,
    staging_identity: DirectoryIdentity,
) -> RollbackOutcome:
    if context.target_identity is None:
        rename_noreplace(context.parent_fd, context.target_name, staging_name)
        try:
            os.stat(
                context.target_name,
                dir_fd=context.parent_fd,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            pass
        else:
            raise ProfileError("profile target remained after atomic rollback")
    else:
        rename_exchange(context.parent_fd, staging_name, context.target_name)
        target = os.stat(
            context.target_name,
            dir_fd=context.parent_fd,
            follow_symlinks=False,
        )
        validate_profile_directory(target)
        if directory_identity(target) != context.target_identity:
            raise ProfileError("old profile generation was not restored")
    staged = os.stat(
        staging_name,
        dir_fd=context.parent_fd,
        follow_symlinks=False,
    )
    validate_profile_directory(staged)
    if directory_identity(staged) != staging_identity:
        raise ProfileError("new profile generation was not restored to staging")
    try:
        os.fsync(context.parent_fd)
    except OSError:
        return RollbackOutcome.RESTORED_NOT_DURABLE
    return RollbackOutcome.RESTORED


def publish_profile(
    context: ProfileContext,
    values: dict[str, object],
    image_files: dict[str, bytes] | None = None,
) -> bool:
    global PUBLICATION_COMMITTED, PUBLICATION_STATE
    PUBLICATION_COMMITTED = False
    PUBLICATION_STATE = PublicationState.UNCHANGED
    token = os.urandom(16).hex()
    staging_name, staging_identity = create_staging_generation(
        context, values, token, image_files
    )
    committed = False
    previous_mask: set[signal.Signals] | None = None
    try:
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, HANDLED_SIGNALS)
        validate_stable_parent(context)
        validate_stable_target(context)
        if context.target_identity is None:
            rename_noreplace(context.parent_fd, staging_name, context.target_name)
        else:
            rename_exchange(context.parent_fd, staging_name, context.target_name)
        PUBLICATION_STATE = PublicationState.PROVISIONAL
        try:
            verify_exchange_result(context, staging_name, staging_identity)
        except Exception as error:
            try:
                rollback_outcome = rollback_provisional_publication(
                    context, staging_name, staging_identity
                )
            except Exception as rollback_error:
                PUBLICATION_STATE = PublicationState.UNCERTAIN
                raise PostCommitError(
                    "profile publication outcome is uncertain; "
                    "atomic rollback could not be verified"
                ) from rollback_error
            if rollback_outcome is RollbackOutcome.RESTORED_NOT_DURABLE:
                PUBLICATION_STATE = PublicationState.ROLLED_BACK_NOT_DURABLE
                raise RollbackDurabilityError(
                    "profile publication was rolled back, but rollback durability "
                    "could not be confirmed"
                ) from error
            PUBLICATION_STATE = PublicationState.ROLLED_BACK
            raise ProfileError("profile changed during atomic publication") from error
        committed = True
        PUBLICATION_COMMITTED = True
        PUBLICATION_STATE = PublicationState.COMMITTED
        os.fsync(context.parent_fd)
    except Exception as error:
        if PUBLICATION_STATE is PublicationState.UNCERTAIN:
            raise
        if committed:
            cleanup_old_generation(context, staging_name, token)
            if isinstance(error, PostCommitError):
                raise
            raise PostCommitError(
                "profile generation committed but parent durability failed"
            ) from error
        try:
            remove_generation(context.parent_fd, staging_name, staging_identity)
            os.fsync(context.parent_fd)
        except (FileNotFoundError, OSError, ProfileError):
            pass
        raise
    finally:
        if previous_mask is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)

    try:
        verify_committed_generation(context, staging_identity, token)
    except Exception as error:
        cleanup_old_generation(context, staging_name, token)
        if isinstance(error, PostCommitError):
            raise
        raise PostCommitError(
            "profile generation committed but verification failed"
        ) from error
    return cleanup_old_generation(context, staging_name, token)


def check_profile(
    context: ProfileContext,
    expected_image_files: dict[str, bytes] | None = None,
) -> None:
    validate_stable_parent(context)
    validate_stable_target(context)
    inspect_artifacts(context)
    if context.target_fd < 0:
        raise ProfileError("profile directory does not exist")
    values, _exists = load_profile(context.target_fd, require_complete=True)
    validate_values(values)
    read_storage_artifact(context.target_fd, required=True, allow_legacy=False)
    if values.get("vsphere_insecure_connection"):
        warn_insecure_vsphere()
    for filename, expected in sorted((expected_image_files or {}).items()):
        content = read_owned_file(context.target_fd, filename)
        if content is None:
            raise ProfileError(f"catalog image file is missing: {filename}")
        if content.encode("utf-8") != expected:
            raise ProfileError(f"catalog image file is not canonical: {filename}")
    validate_stable_parent(context)
    validate_stable_target(context)
    for filename in FILENAMES:
        print(f"OK {filename}")
    print(f"OK {STORAGE_FILENAME}")
    for filename in sorted(expected_image_files or {}):
        print(f"OK {filename}")
    print("OK profile")


def main() -> int:
    global PUBLICATION_COMMITTED, PUBLICATION_STATE
    PUBLICATION_COMMITTED = False
    PUBLICATION_STATE = PublicationState.UNCHANGED
    arguments = parse_args()
    for signum in HANDLED_SIGNALS:
        signal.signal(signum, signal_handler)
    context = None
    try:
        image_sources = (
            discover_image_sources() if arguments.images_file is not None else None
        )
        images = (
            load_images_yaml(arguments.images_file, image_sources)
            if arguments.images_file is not None and image_sources is not None
            else None
        )
        image_files = (
            render_catalog_images(images, image_sources)
            if images is not None and image_sources is not None
            else None
        )
        input_values = (
            load_yaml_values(arguments.input_file)
            if arguments.input_file is not None
            else None
        )
        if input_values is not None and input_values["vsphere_insecure_connection"]:
            warn_insecure_vsphere()
            if not arguments.allow_insecure_vsphere:
                raise ProfileError(
                    "insecure vSphere TLS requires --allow-insecure-vsphere"
                )
        context = acquire_profile(arguments.profile_dir)
        if arguments.check:
            check_profile(context, image_files)
            return 0
        inspect_artifacts(context)
        if context.target_fd >= 0:
            existing, updating = load_profile(context.target_fd, require_complete=False)
        else:
            existing, updating = {}, False
        values = input_values if input_values is not None else collect_values(existing)
        if values["vsphere_insecure_connection"] and input_values is None:
            warn_insecure_vsphere()
            raise ProfileError(
                "insecure vSphere TLS requires YAML mode and --allow-insecure-vsphere"
            )
        if not arguments.yes:
            confirm_profile(values, images)
        cleanup_complete = publish_profile(context, values, image_files)
        action = "updated" if updating else "created"
        print(f"Profile {action}: {context.path}")
        if not cleanup_complete:
            print(
                "packer profile warning: profile committed; old generation cleanup is incomplete",
                file=sys.stderr,
            )
        return 0
    except Cancelled as error:
        print(f"packer profile cancelled: {error}", file=sys.stderr)
        return 130
    except ProfileError as error:
        fail(str(error))
    except OSError:
        if PUBLICATION_COMMITTED:
            fail(
                "profile generation committed; post-commit filesystem operation failed"
            )
        fail("filesystem operation failed before commit")
    finally:
        if context is not None:
            close_profile(context)


if __name__ == "__main__":
    raise SystemExit(main())
