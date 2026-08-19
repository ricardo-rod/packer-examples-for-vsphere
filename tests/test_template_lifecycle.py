from __future__ import annotations

import ast
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import time
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROMOTE = ROOT / "scripts/promote-template"
RUN = ROOT / "scripts/packer-run"
VALIDATE = ROOT / "scripts/validate-template"
CANDIDATE = "linux-rhel-10.2-candidate-20260803T120000Z-run-alpha-01"
BASE = "linux-rhel-10.2"
GOLDEN = f"{BASE}-golden"
FOLDER = "/dc/vm/templates"
LOCK_PATH = "/Datacenter-IT-Despacho/vm/Infrastructure/packer-validation-lock-v3"
SECRET = "password-secret-canary"
EVIDENCE_ROOT = ROOT / ".test-validation-evidence"

FAKE_GOVC = r"""#!/usr/bin/env python3
import fnmatch
import json
import os
import pathlib
import sys
import time

if os.environ.get("FAKE_GOVC_STALL") == "1":
    time.sleep(35)

state_path = pathlib.Path(os.environ["FAKE_GOVC_STATE"])
log_path = pathlib.Path(os.environ["FAKE_GOVC_LOG"])
state = json.loads(state_path.read_text())
args = sys.argv[1:]

def save():
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))

def log_mutation():
    with log_path.open("a") as stream:
        stream.write(json.dumps(args, separators=(",", ":")) + "\n")

def fail(key):
    remaining = state.setdefault("failures", {}).get(key, 0)
    if remaining:
        state["failures"][key] = remaining - 1
        save()
        print(os.environ["GOVC_PASSWORD"], file=sys.stderr)
        raise SystemExit(1)

if (os.environ.get("FAKE_GOVC_STALL_AFTER_ROTATION") == "1"
        and not state.get("stall_after_rotation_consumed")
        and any("-previous-" in path for path in state["objects"])):
    state["stall_after_rotation_consumed"] = True
    save()
    time.sleep(35)

command = args[0]
if command == "find":
    object_type = args[args.index("-type") + 1]
    pattern = args[args.index("-name") + 1]
    for path, item in sorted(state["objects"].items()):
        if object_type == "m" and fnmatch.fnmatchcase(pathlib.PurePosixPath(path).name, pattern):
            print(path)
elif command == "vm.info":
    path = args[-1]
    item = state["objects"].get(path)
    matched_path = path
    if item is None and path.startswith("vm-"):
        matches = [(candidate_path, value) for candidate_path, value in state["objects"].items()
                   if value.get("artifact_identity", {}).get("moref", "vm-101") == path
                   and "-candidate-" in pathlib.PurePosixPath(candidate_path).name]
        if len(matches) == 1:
            matched_path, item = matches[0]
    if item is None:
        raise SystemExit(1)
    identity = item.get("artifact_identity", {
        "bios_uuid": "42000000-0000-0000-0000-000000000001",
        "instance_uuid": "50000000-0000-0000-0000-000000000001",
        "moref": "vm-101",
    })
    object_name = item.get("name", pathlib.PurePosixPath(matched_path).name)
    config = {"template": item["template"], "uuid": identity["bios_uuid"],
              "instanceUuid": identity["instance_uuid"],
              "changeVersion": item.get("change_version", "1")}
    print(json.dumps({"virtualMachines": [{"name": object_name,
        "self": {"value": identity["moref"], "type": "VirtualMachine"},
        "config": config,
        "runtime": {"powerState": item["power_state"]}}]}))
elif command == "fields.info":
    field = args[args.index("-n") + 1]
    moref = args[-1]
    if field == "packer.validation.evidence.v3":
        value = state.setdefault("custom_fields", {}).get(field, os.environ.get("FAKE_PROVIDER_MARKER", ""))
    else:
        value = state.setdefault("custom_fields", {}).get(field, "")
    info = [] if value == "" else [{"object": {"type": "VirtualMachine", "value": moref},
        "path": moref, "name": "candidate", "key": field, "value": value}]
    print(json.dumps({"info": info}))
elif command == "fields.set":
    field, value, moref = args[1:4]
    state.setdefault("custom_fields", {})[field] = value
    save()
elif command == "vm.clone":
    log_mutation()
    fail("clone")
    source = args[args.index("-vm") + 1]
    folder = args[args.index("-folder") + 1]
    target = args[-1]
    if source.startswith("vm-"):
        source_matches = [path for path, value in state["objects"].items()
                          if value.get("artifact_identity", {}).get("moref", "vm-101") == source
                          and "-candidate-" in pathlib.PurePosixPath(path).name]
        source = source_matches[0] if len(source_matches) == 1 else source
    if source not in state["objects"]:
        raise SystemExit(1)
    state["objects"][f"{folder}/{target}"] = {"template": False, "power_state": "poweredOff"}
    mutation = os.environ.get("FAKE_MUTATE_SOURCE_AFTER_CLONE")
    if mutation == "change_version":
        state["objects"][source]["change_version"] = state["objects"][source].get("change_version", "1") + "m"
    elif mutation == "marker":
        state.setdefault("custom_fields", {})["packer.validation.evidence.v3"] = "tampered"
    elif mutation == "lock":
        state["objects"][source]["annotation"] = "foreign-owner"
        state["objects"][source]["change_version"] = state["objects"][source].get("change_version", "1") + "m"
    save()
elif command == "vm.markastemplate":
    log_mutation()
    fail("mark")
    state["objects"][args[-1]]["template"] = True
    save()
elif command == "object.rename":
    log_mutation()
    source, target = args[-2:]
    fail(f"rename:{target}")
    destination = str(pathlib.PurePosixPath(source).parent / target)
    if source not in state["objects"] or destination in state["objects"]:
        raise SystemExit(1)
    state["objects"][destination] = state["objects"].pop(source)
    save()
elif command == "vm.destroy":
    log_mutation()
    fail("destroy")
    if args[-1] not in state["objects"]:
        raise SystemExit(1)
    del state["objects"][args[-1]]
    save()
else:
    raise SystemExit(2)
"""

FAKE_LOCK_HELPER = r"""#!/usr/bin/python3
import hashlib
import json
import os
import pathlib
import signal
import sys
import time

state_path = pathlib.Path(os.environ["FAKE_GOVC_STATE"])
state = json.loads(state_path.read_text())
request = json.loads(sys.stdin.read())
operation = request["operation"]
canonical = lambda value: json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n"

def emit(ok, status, **values):
    print(json.dumps({"ok": ok, "status": status, "operation_id": request["operation_id"], **values}, separators=(",", ":"), sort_keys=True))

def save():
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))

def authority():
    return state["objects"]["/Datacenter-IT-Despacho/vm/Infrastructure/packer-validation-lock-v3"]

def status(wal, key_count):
    result = {"state": wal["state"], "lock_identity": wal["lock_identity"],
              "candidate_identity": wal["candidate_identity"], "operation_id": wal["operation_id"],
              "acquired_change_version": wal["acquired_change_version"],
              "owner_value_sha256": wal["owner_value_sha256"],
              "acquisition_proof_sha256": wal["acquisition_proof_sha256"],
              "reserved_key_count": key_count}
    if wal["restored_change_version"]:
        result["restored_change_version"] = wal["restored_change_version"]
    return result

state.setdefault("lock_operations", []).append(operation)
save()
wal_path = pathlib.Path(request["recovery_path"])

if operation == "acquire-lock-vm":
    item = authority()
    if wal_path.exists():
        emit(False, "lock_vm_acquire_recovery_required", error="lock VM WAL creation failed")
        raise SystemExit(1)
    if item.get("lock_value"):
        emit(False, "lock_vm_acquire_recovery_required", error="lock VM acquisition failed")
        raise SystemExit(1)
    owner = {"actor": request["actor"], "authority_moref": request["lock_identity"]["candidate_moref"],
             "candidate_moref": request["candidate_identity"]["candidate_moref"], "deadline": request["deadline"],
             "operation_id": request["operation_id"], "primitive": "dedicated-lock-vm-extra-config-v3",
             "run_id": request["run_id"], "schema_version": 3, "started_at": request["started_at"],
             "target_identity_sha256": hashlib.sha256(canonical(request["candidate_identity"]).encode()).hexdigest()}
    value = canonical(owner).removesuffix("\n")
    owner_hash = hashlib.sha256(value.encode()).hexdigest()
    original = item.get("change_version", "10")
    acquired = original + "x"
    proof_payload = {"schema_version": 3, "primitive": "dedicated-lock-vm-extra-config-v3",
                     "lock_identity": request["lock_identity"], "candidate_identity": request["candidate_identity"],
                     "operation_id": request["operation_id"], "owner_value_sha256": owner_hash,
                     "acquired_change_version": acquired}
    proof = hashlib.sha256(canonical(proof_payload).encode()).hexdigest()
    wal = {"schema_version": 3, "primitive": "dedicated-lock-vm-extra-config-v3", "kind": "lock-vm-acquire",
           "state": "acquired", "operation_id": request["operation_id"], "run_id": request["run_id"],
           "started_at": request["started_at"], "deadline": request["deadline"], "lock_identity": request["lock_identity"],
           "candidate_identity": request["candidate_identity"], "original_reserved_key_absent": True,
           "original_change_version": original, "reserved_key": "guestinfo.packer.validation.lock.v3",
           "intended_values": [{"name": "owner", "value": value, "value_sha256": owner_hash}], "winner": "owner",
           "acquired_change_version": acquired, "owner_value_sha256": owner_hash, "acquisition_proof_sha256": proof,
           "restored_change_version": "", "failure": ""}
    wal_path.write_text(canonical(wal)); wal_path.chmod(0o600)
    item["lock_value"] = value; item["change_version"] = acquired; save()
    failure_mode = os.environ.get("FAKE_LOCK_ACQUIRE_OUTCOME")
    if failure_mode == "malformed": sys.stdout.write("{"); raise SystemExit(0)
    if failure_mode == "valid-invalid": emit(True, "lock_vm_acquired", unexpected=True); raise SystemExit(0)
    if failure_mode == "timeout": time.sleep(1); raise SystemExit(0)
    if failure_mode == "killed": os.kill(os.getpid(), signal.SIGKILL)
    if failure_mode == "nonzero": emit(False, "lock_vm_acquire_recovery_required"); raise SystemExit(1)
    emit(True, "lock_vm_acquired", lock_vm_status_v3=status(wal, 1))
elif operation in {"verify-lock-vm", "release-lock-vm"}:
    wal = json.loads(wal_path.read_text())
    item = authority()
    exact = all(request.get(key) == wal.get(key) for key in ("lock_identity", "candidate_identity", "operation_id", "owner_value_sha256", "acquisition_proof_sha256"))
    if not exact or item.get("lock_value") != wal["intended_values"][0]["value"]:
        emit(False, "lock_vm_ownership_lost", error="lock VM ownership verification failed"); raise SystemExit(1)
    if operation == "verify-lock-vm":
        emit(True, "lock_vm_owned", lock_vm_status_v3=status(wal, 1))
    else:
        if os.environ.get("FAKE_LOCK_FAIL") == "release":
            emit(False, "lock_vm_release_recovery_required", error="lock VM release failed"); raise SystemExit(1)
        item["lock_value"] = ""; item["change_version"] += "r"
        wal.update(state="resolved", restored_change_version=item["change_version"], restoration_reserved_key_count=0,
                   restoration_authority_identity_exact=True, restoration_target_identity_exact=True)
        wal_path.write_text(canonical(wal)); save()
        emit(True, "lock_vm_released", lock_vm_status_v3=status(wal, 0))
else:
    emit(False, "invalid_request", error="unsupported test operation")
    raise SystemExit(2)
"""


def template() -> dict[str, object]:
    return {"template": True, "power_state": "poweredOff"}


@pytest.fixture(autouse=True)
def clean_evidence_root():
    yield
    shutil.rmtree(EVIDENCE_ROOT, ignore_errors=True)


@pytest.fixture
def govc_environment(tmp_path: Path) -> tuple[dict[str, str], Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "govc"
    fake.write_text(FAKE_GOVC)
    fake.chmod(0o755)
    helper_dir = EVIDENCE_ROOT / "helpers" / tmp_path.name
    helper_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    lock_helper = helper_dir / "vsphere-lock"
    lock_helper.write_text(FAKE_LOCK_HELPER)
    lock_helper.chmod(0o755)
    state_path = tmp_path / "state.json"
    log_path = tmp_path / "govc.log"
    log_path.write_text("")
    environment = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_GOVC_LOG": str(log_path),
        "FAKE_GOVC_STATE": str(state_path),
        "GOVC_PASSWORD": SECRET,
        "GOVC_URL": "https://vcenter.example.test/sdk",
        "GOVC_USERNAME": "automation@example.test",
        "TEST_INTERNAL_LOCK_HELPER_PATH": str(lock_helper),
    }
    return environment, state_path, log_path


def write_state(
    path: Path, objects: dict[str, object], failures: dict[str, int] | None = None
):
    objects = dict(objects)
    objects.setdefault(
        LOCK_PATH,
        {
            "template": False,
            "power_state": "poweredOff",
            "change_version": "10",
            "artifact_identity": {
                "bios_uuid": "42000000-0000-0000-0000-000000000100",
                "instance_uuid": "50000000-0000-0000-0000-000000000100",
                "moref": "vm-100",
            },
        },
    )
    path.write_text(
        json.dumps(
            {"failures": failures or {}, "objects": objects, "custom_fields": {}}
        )
    )


def invoke(
    environment: dict[str, str],
    tmp_path: Path,
    *arguments: str,
) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
    environment = dict(environment)
    helper_path = environment.pop("TEST_INTERNAL_LOCK_HELPER_PATH")
    test_promote = Path(helper_path).with_name("promote-template-test")
    if not test_promote.exists():
        source = PROMOTE.read_text().replace(
            'LOCK_HELPER_PATH = Path("/srv/iac/packer/bin/vsphere-lock")',
            f"LOCK_HELPER_PATH = Path({helper_path!r})",
        )
        source = source.replace(
            'environment.update({"LC_ALL": "C"})',
            'environment.update({"LC_ALL": "C", **{key: value for key, value in os.environ.items() if key.startswith("FAKE_")}})',
        )
        test_promote.write_text(source)
        test_promote.chmod(0o755)
    if "--validation-evidence" in arguments:
        evidence_path = Path(arguments[arguments.index("--validation-evidence") + 1])
        if evidence_path.exists():
            try:
                environment["FAKE_PROVIDER_MARKER"] = (
                    json.loads(evidence_path.read_text())
                    .get("provider_marker", {})
                    .get("value", "")
                )
            except json.JSONDecodeError:
                pass
    if "FAKE_PROVIDER_MARKER_OVERRIDE" in environment:
        environment["FAKE_PROVIDER_MARKER"] = environment[
            "FAKE_PROVIDER_MARKER_OVERRIDE"
        ]
    result = subprocess.run(
        [str(test_promote), *arguments],
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.stdout, result.stderr
    payload = json.loads(result.stdout)
    assert (
        result.stdout
        == json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n"
    )
    assert result.stderr == ""
    assert SECRET not in result.stdout + result.stderr
    return result, payload


def promotion_arguments(tmp_path: Path) -> list[str]:
    evidence_directory = EVIDENCE_ROOT / tmp_path.name
    evidence_directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    evidence_path = evidence_directory / "validation-evidence.json"
    validated_at = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime(
        "%Y%m%dT%H%M%SZ"
    )
    candidate_digest = hashlib.sha256(CANDIDATE.encode("ascii")).hexdigest()[:40]
    clone_name = f"r102-v-{candidate_digest}-{validated_at.lower()}-a1b2c3d4"
    evidence = {
        "accounts": {
            "ansible_username": "ansible",
            "ansible_expired": True,
            "ansible_locked": True,
            "ansible_no_authorized_keys": True,
            "ansible_no_sudo": True,
            "ansible_nologin": True,
            "build_expired": True,
            "build_locked": True,
            "build_no_authorized_keys": True,
            "build_no_sudo": True,
            "build_nologin": True,
            "build_username": "packer",
            "validation_key_only": True,
            "validation_password_locked": True,
            "validation_sudo": True,
            "validation_username": "template-validator",
        },
        "candidate_identity": {
            "bios_uuid": "42000000-0000-0000-0000-000000000001",
            "instance_uuid": "50000000-0000-0000-0000-000000000001",
            "moref": "vm-101",
            "name": CANDIDATE,
            "change_version": "1",
        },
        "candidate": CANDIDATE,
        "candidate_build_timestamp": "20260803T120000Z",
        "checks": {
            "build_credentials_rejected": True,
            "first_boot_completed": True,
            "operational_access_confirmed": True,
        },
        "cleanup": "verified_absent",
        "clone_identity": {
            "bios_uuid": "42000000-0000-0000-0000-000000000002",
            "instance_uuid": "50000000-0000-0000-0000-000000000002",
            "moref": "vm-201",
            "name": clone_name,
            "change_version": "1",
        },
        "control_clone_identity": {
            "bios_uuid": "42000000-0000-0000-0000-000000000003",
            "change_version": "1",
            "instance_uuid": "50000000-0000-0000-0000-000000000003",
            "moref": "vm-202",
            "name": clone_name + "c",
        },
        "control_machine_id_sha256": "c" * 64,
        "dbus_machine_id_symlink": True,
        "golden": GOLDEN,
        "guest": {
            "cloud_init_datasource": "vmware",
            "cloud_init_status": "done",
            "cloud_init_version": "24.4",
            "guest_ipv4": "192.0.2.10",
            "hostname": "rhel102-val-20260803t123000z-a1b2c3d4",
            "instance_id": "validation-instance",
            "ipv4_agreement": True,
            "provider_ipv4": "192.0.2.10",
            "selected_nic_mac": "00:50:56:aa:bb:cc",
            "vmtools_active": True,
        },
        "machine_id_valid": True,
        "machine_id_unique": True,
        "machine_id_sha256": "a" * 64,
        "network_mode": "dhcp",
        "run_id": "run-alpha-01",
        "schema_version": 3,
        "seal_attestation_sha256": "b" * 64,
        "seal_attestation_valid": True,
        "ssh_host_key_fingerprint": "SHA256:" + "A" * 43,
        "started_at": validated_at,
        "targets": {
            "datacenter_moref": "datacenter-2",
            "datastore_moref": "datastore-3",
            "folder_moref": "group-v4",
            "network_moref": "network-5",
            "resource_pool_moref": "resgroup-6",
        },
        "timings_ms": {
            "boot_ms": 2000,
            "cleanup_ms": 100,
            "clone_ms": 1000,
            "connect_ms": 200,
            "ssh_ms": 500,
            "total_ms": 4000,
        },
        "validated_at": validated_at,
        "validation_clone": clone_name,
        "validation_key_fingerprint": "SHA256:" + "B" * 43,
        "validation_type": "govmomi-disposable-clone-first-boot",
        "lock_primitive": "dedicated-lock-vm-extra-config-v3",
        "lock_authority_identity": {
            "bios_uuid": "42000000-0000-0000-0000-000000000100",
            "instance_uuid": "50000000-0000-0000-0000-000000000100",
            "moref": "vm-100",
            "name": "packer-validation-lock-v3",
        },
        "lock_operation_id": "0123456789abcdef0123456789abcdef",
        "lock_target_identity": {
            "bios_uuid": "42000000-0000-0000-0000-000000000001",
            "instance_uuid": "50000000-0000-0000-0000-000000000001",
            "moref": "vm-101",
            "name": CANDIDATE,
        },
        "lock_acquired_version": "11",
        "validation_lock_wal": evidence_path.name + ".lock-wal-v3.json",
    }
    wal_authority = {
        "candidate_bios_uuid": evidence["lock_authority_identity"]["bios_uuid"],
        "candidate_instance_uuid": evidence["lock_authority_identity"]["instance_uuid"],
        "candidate_moref": evidence["lock_authority_identity"]["moref"],
        "candidate_name": evidence["lock_authority_identity"]["name"],
    }
    wal_target = {
        "candidate_bios_uuid": evidence["lock_target_identity"]["bios_uuid"],
        "candidate_instance_uuid": evidence["lock_target_identity"]["instance_uuid"],
        "candidate_moref": evidence["lock_target_identity"]["moref"],
        "candidate_name": evidence["lock_target_identity"]["name"],
    }
    deadline = (
        datetime.strptime(validated_at, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        + timedelta(seconds=45)
    ).strftime("%Y%m%dT%H%M%SZ")

    def canonical(value: object) -> str:
        return (
            json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
            + "\n"
        )

    owner = {
        "actor": "validation",
        "authority_moref": "vm-100",
        "candidate_moref": "vm-101",
        "deadline": deadline,
        "operation_id": evidence["lock_operation_id"],
        "primitive": evidence["lock_primitive"],
        "run_id": evidence["run_id"],
        "schema_version": 3,
        "started_at": validated_at,
        "target_identity_sha256": __import__("hashlib")
        .sha256(canonical(wal_target).encode())
        .hexdigest(),
    }
    owner_value = canonical(owner).removesuffix("\n")
    owner_hash = __import__("hashlib").sha256(owner_value.encode()).hexdigest()
    proof_payload = {
        "schema_version": 3,
        "primitive": evidence["lock_primitive"],
        "lock_identity": wal_authority,
        "candidate_identity": wal_target,
        "operation_id": evidence["lock_operation_id"],
        "owner_value_sha256": owner_hash,
        "acquired_change_version": evidence["lock_acquired_version"],
    }
    proof = __import__("hashlib").sha256(canonical(proof_payload).encode()).hexdigest()
    evidence["acquisition_proof_sha256"] = proof
    validation_wal = {
        "schema_version": 3,
        "primitive": evidence["lock_primitive"],
        "kind": "lock-vm-acquire",
        "state": "resolved",
        "operation_id": evidence["lock_operation_id"],
        "run_id": evidence["run_id"],
        "started_at": validated_at,
        "deadline": deadline,
        "lock_identity": wal_authority,
        "candidate_identity": wal_target,
        "original_reserved_key_absent": True,
        "original_change_version": "10",
        "reserved_key": "guestinfo.packer.validation.lock.v3",
        "intended_values": [
            {"name": "owner", "value": owner_value, "value_sha256": owner_hash}
        ],
        "winner": "owner",
        "acquired_change_version": "11",
        "owner_value_sha256": owner_hash,
        "acquisition_proof_sha256": proof,
        "restored_change_version": "12",
        "restoration_reserved_key_count": 0,
        "restoration_authority_identity_exact": True,
        "restoration_target_identity_exact": True,
        "failure": "",
    }
    wal_path = evidence_path.with_name(evidence["validation_lock_wal"])
    wal_path.write_text(canonical(validation_wal))
    wal_path.chmod(0o600)
    without_marker = dict(evidence)
    evidence_digest = (
        __import__("hashlib")
        .sha256(
            (
                json.dumps(
                    without_marker,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    sort_keys=True,
                )
                + "\n"
            ).encode()
        )
        .hexdigest()
    )
    marker_value = json.dumps(
        {
            "candidate_bios_uuid": evidence["candidate_identity"]["bios_uuid"],
            "candidate_change_version": evidence["candidate_identity"][
                "change_version"
            ],
            "candidate_instance_uuid": evidence["candidate_identity"]["instance_uuid"],
            "candidate_moref": evidence["candidate_identity"]["moref"],
            "evidence_sha256": evidence_digest,
            "run_id": evidence["run_id"],
            "schema_version": 3,
        },
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    evidence["provider_marker"] = {
        "key": "packer.validation.evidence.v3",
        "value": marker_value,
        "sha256": __import__("hashlib").sha256(marker_value.encode()).hexdigest(),
    }
    evidence_path.write_text(
        json.dumps(evidence, separators=(",", ":"), sort_keys=True) + "\n"
    )
    evidence_path.chmod(0o600)
    profile_path = evidence_directory / "profile.yaml"
    profile_path.write_text((ROOT / "packer-profile.example.yaml").read_text())
    profile_path.chmod(0o600)
    (tmp_path / "manifests").mkdir(mode=0o700, exist_ok=True)
    return [
        CANDIDATE,
        "--validation-evidence",
        str(evidence_path),
        "--profile-file",
        str(profile_path),
        "--promotion-time",
        "20260803T130000Z",
        "--record-path",
        str(tmp_path / "manifests/promotion.json"),
    ]


def load_promoter():
    loader = importlib.machinery.SourceFileLoader("promote_template", str(PROMOTE))
    spec = importlib.util.spec_from_loader("promote_template", loader)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_compact_clone_name_verification_is_candidate_bound_and_byte_bounded():
    promoter = load_promoter()
    started = "20260819T023132Z"
    digest = hashlib.sha256(CANDIDATE.encode("ascii")).hexdigest()[:40]
    validation = f"r102-v-{digest}-{started.lower()}-{'a' * 13}"
    control = validation + "c"
    assert len(validation.encode()) == 78
    assert len(control.encode()) == 79
    assert promoter.clone_names_match(CANDIDATE, started, validation, control)
    assert not promoter.clone_names_match(CANDIDATE + "x", started, validation, control)
    assert not promoter.clone_names_match(
        CANDIDATE, "20260819T023133Z", validation, control
    )
    assert not promoter.clone_names_match(
        CANDIDATE, started, validation, validation + "x"
    )
    assert not promoter.clone_names_match(
        CANDIDATE, started, validation + "a", control + "a"
    )


def test_atomic_provenance_rejects_replaced_parent_symlink(tmp_path: Path):
    promoter = load_promoter()
    parent = tmp_path / "records"
    outside = tmp_path / "outside"
    parent.mkdir(mode=0o700)
    outside.mkdir(mode=0o700)
    parent.rename(tmp_path / "original-records")
    parent.symlink_to(outside, target_is_directory=True)
    with pytest.raises(promoter.PromotionError, match="could not be published"):
        promoter.atomic_write(parent / "promotion.json", {"ok": True})
    assert not (outside / "promotion.json").exists()


def test_atomic_provenance_rejects_hardlinked_target(tmp_path: Path):
    promoter = load_promoter()
    parent = tmp_path / "records"
    parent.mkdir(mode=0o700)
    original = parent / "original.json"
    target = parent / "promotion.json"
    original.write_text("unchanged")
    original.chmod(0o600)
    os.link(original, target)
    with pytest.raises(promoter.PromotionError, match="could not be published"):
        promoter.atomic_write(target, {"ok": True})
    assert original.read_text() == "unchanged"


def test_lock_helper_executes_opened_inode_after_path_swap(monkeypatch):
    promoter = load_promoter()
    directory = EVIDENCE_ROOT / "descriptor-swap"
    directory.mkdir(parents=True, mode=0o700)
    helper = directory / "vsphere-lock"
    replacement = directory / "replacement"
    helper.write_text(
        "#!/usr/bin/python3\nimport json,sys\nr=json.load(sys.stdin)\n"
        "print(json.dumps({'ok':True,'status':'original','operation_id':r['operation_id']}))\n"
    )
    replacement.write_text(
        "#!/usr/bin/python3\nimport json,sys\nr=json.load(sys.stdin)\n"
        "print(json.dumps({'ok':True,'status':'replacement','operation_id':r['operation_id']}))\n"
    )
    helper.chmod(0o755)
    replacement.chmod(0o755)
    monkeypatch.setenv("GOVC_URL", "https://vcenter.example.test/sdk")
    monkeypatch.setenv("GOVC_USERNAME", "user")
    monkeypatch.setenv("GOVC_PASSWORD", SECRET)

    def swap(_descriptor):
        helper.rename(directory / "original")
        replacement.rename(helper)

    lock = promoter.DedicatedLockVM(
        time.monotonic() + 60,
        wal_path=directory / "probe.json",
        opened_hook=swap,
        opener=lambda: promoter.open_lock_helper(helper),
    )
    result = lock.call({"operation": "verify"}, "probe_failed")
    assert result["status"] == "original"


def test_production_lock_helper_path_is_fixed_and_descriptor_executed():
    source = PROMOTE.read_text()
    assert 'LOCK_HELPER_PATH = Path("/srv/iac/packer/bin/vsphere-lock")' in source
    assert "PACKER_VSPHERE_LOCK_HELPER" not in source
    assert 'f"/proc/self/fd/{descriptor}"' in source
    assert "pass_fds=(descriptor,)" in source


def test_vmlock_has_no_wal_bypassing_api_or_unaudited_commit_callers():
    validation_source = (ROOT / "internal/validation/validation.go").read_text()
    helper_source = (ROOT / "cmd/vsphere-lock/main.go").read_text()
    assert "vmlock.Prepare(" not in validation_source
    assert "vmlock.Commit(" not in validation_source
    assert "vmlock.AcquireLockVMV3(" in validation_source
    assert 'case "prepare-acquire"' not in helper_source
    assert 'input.Operation == "prepare-acquire"' in helper_source


def test_lock_helper_executes_opened_inode_after_parent_swap(monkeypatch):
    promoter = load_promoter()
    directory = EVIDENCE_ROOT / "descriptor-parent-swap"
    directory.mkdir(parents=True, mode=0o700)
    helper = directory / "vsphere-lock"
    helper.write_text(
        "#!/usr/bin/python3\nimport json,sys\nr=json.load(sys.stdin)\n"
        "print(json.dumps({'ok':True,'status':'original','operation_id':r['operation_id']}))\n"
    )
    helper.chmod(0o755)
    monkeypatch.setenv("GOVC_URL", "https://vcenter.example.test/sdk")
    monkeypatch.setenv("GOVC_USERNAME", "user")
    monkeypatch.setenv("GOVC_PASSWORD", SECRET)

    def swap(_descriptor):
        directory.rename(EVIDENCE_ROOT / "opened-parent")
        directory.mkdir(mode=0o700)
        replacement = directory / "vsphere-lock"
        replacement.write_text(
            "#!/usr/bin/python3\nimport json,sys\nr=json.load(sys.stdin)\n"
            "print(json.dumps({'ok':True,'status':'replacement','operation_id':r['operation_id']}))\n"
        )
        replacement.chmod(0o755)

    lock = promoter.DedicatedLockVM(
        time.monotonic() + 60,
        wal_path=directory / "probe.json",
        opened_hook=swap,
        opener=lambda: promoter.open_lock_helper(helper),
    )
    assert lock.call({"operation": "verify"}, "probe_failed")["status"] == "original"


def test_lock_helper_parent_budget_is_hard_cap_plus_termination_margin():
    promoter = load_promoter()
    operation = promoter.DedicatedLockVM(
        time.monotonic() + 60, wal_path=Path("/unused")
    ).operation()
    assert operation["parent_timeout"] == promoter.LOCK_HELPER_PARENT_TIMEOUT_SECONDS
    assert operation["timeout_seconds"] == promoter.LOCK_HELPER_HARD_CAP_SECONDS
    assert operation["parent_timeout"] == (
        promoter.LOCK_HELPER_HARD_CAP_SECONDS
        + promoter.LOCK_HELPER_TERMINATION_GRACE_SECONDS
    )
    assert len(operation["operation_id"]) == 32


@pytest.mark.parametrize("hazard", ["symlink", "writable_parent", "hardlink"])
def test_lock_helper_rejects_unsafe_inode_and_parents(hazard: str):
    promoter = load_promoter()
    directory = EVIDENCE_ROOT / f"helper-{hazard}"
    directory.mkdir(parents=True, mode=0o700)
    helper = directory / "vsphere-lock"
    helper.write_text("#!/bin/sh\nexit 0\n")
    helper.chmod(0o755)
    if hazard == "symlink":
        target = directory / "target"
        helper.rename(target)
        helper.symlink_to(target)
    elif hazard == "writable_parent":
        directory.chmod(0o770)
    else:
        os.link(helper, directory / "second-link")
    with pytest.raises(promoter.PromotionError, match="unsafe|opened safely"):
        promoter.open_lock_helper(helper)


@pytest.mark.parametrize("hazard", ["wrong_mode", "empty", "oversized"])
def test_lock_helper_rejects_size_and_mode_directly(hazard: str):
    promoter = load_promoter()
    directory = EVIDENCE_ROOT / f"helper-{hazard}"
    directory.mkdir(parents=True, mode=0o700)
    helper = directory / "vsphere-lock"
    helper.write_text("#!/bin/sh\nexit 0\n")
    helper.chmod(0o755)
    if hazard == "wrong_mode":
        helper.chmod(0o700)
    elif hazard == "empty":
        helper.write_bytes(b"")
    else:
        with helper.open("r+b") as stream:
            stream.truncate(promoter.LOCK_HELPER_MAX_BYTES + 1)
    with pytest.raises(promoter.PromotionError, match="inode is unsafe"):
        promoter.open_lock_helper(helper)


def test_lock_helper_rejects_unsafe_root_descriptor(monkeypatch, tmp_path: Path):
    promoter = load_promoter()
    helper = tmp_path / "vsphere-lock"
    helper.write_text("#!/bin/sh\nexit 0\n")
    helper.chmod(0o755)
    real_fstat = os.fstat
    first = True

    def unsafe_first_fstat(descriptor):
        nonlocal first
        metadata = real_fstat(descriptor)
        if first:
            first = False
            return types.SimpleNamespace(
                st_mode=metadata.st_mode | 0o022,
                st_uid=0,
                st_nlink=metadata.st_nlink,
            )
        return metadata

    monkeypatch.setattr(os, "fstat", unsafe_first_fstat)
    with pytest.raises(promoter.PromotionError, match="filesystem root is unsafe"):
        promoter.open_lock_helper(helper)


@pytest.mark.parametrize(
    "failure_mode",
    ["malformed", "valid-invalid", "timeout", "killed", "nonzero"],
)
def test_ambiguous_committed_cas_preserves_exact_wal_and_stops(
    govc_environment: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    failure_mode: str,
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    environment["FAKE_LOCK_ACQUIRE_OUTCOME"] = failure_mode
    arguments = promotion_arguments(tmp_path)
    result, payload = invoke(environment, tmp_path, *arguments)
    assert result.returncode == 2
    assert payload["error"]["code"] in {"lock_vm_unavailable", "invalid_lock_response"}
    wal_path = Path(
        arguments[arguments.index("--record-path") + 1] + ".lock-wal-v3.json"
    )
    wal = json.loads(wal_path.read_text())
    assert wal["state"] == "acquired"
    assert wal["failure"] == ""
    assert wal["candidate_identity"] == {
        "candidate_bios_uuid": "42000000-0000-0000-0000-000000000001",
        "candidate_instance_uuid": "50000000-0000-0000-0000-000000000001",
        "candidate_moref": "vm-101",
        "candidate_name": CANDIDATE,
    }
    assert wal["original_change_version"] == "10"
    assert len(wal["intended_values"]) == 1
    intended = wal["intended_values"][0]
    assert intended["name"] == "owner"
    assert (
        intended["value_sha256"]
        == __import__("hashlib").sha256(intended["value"].encode()).hexdigest()
    )
    assert "dedicated-lock-vm-extra-config-v3" in intended["value"]
    assert len(wal["operation_id"]) == 32
    assert wal_path.stat().st_mode & 0o777 == 0o600
    assert wal_path.stat().st_size <= 512 * 1024
    persisted = json.loads(state_path.read_text())
    assert persisted["objects"][f"{FOLDER}/{CANDIDATE}"] == template()
    assert persisted["objects"][LOCK_PATH]["lock_value"] == intended["value"]
    assert persisted["lock_operations"] == ["acquire-lock-vm"]
    assert mutation_log.read_text() == ""


def test_wal_write_failure_prevents_acquire_cas(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    arguments = promotion_arguments(tmp_path)
    wal_path = Path(
        arguments[arguments.index("--record-path") + 1] + ".lock-wal-v3.json"
    )
    wal_path.write_text("unsafe")
    wal_path.chmod(0o644)
    result, payload = invoke(environment, tmp_path, *arguments)
    assert result.returncode == 2
    assert payload["error"]["code"] == "lock_vm_unavailable"
    candidate = json.loads(state_path.read_text())["objects"][f"{FOLDER}/{CANDIDATE}"]
    assert candidate.get("annotation", "") == ""
    assert candidate.get("change_version", "1") == "1"
    assert (
        json.loads(state_path.read_text())["objects"][LOCK_PATH].get("lock_value", "")
        == ""
    )
    assert mutation_log.read_text() == ""


def test_dry_run_is_stable_json_and_does_not_mutate(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, _log_path = govc_environment
    initial = {f"{FOLDER}/{CANDIDATE}": template()}
    write_state(state_path, initial)
    arguments = [*promotion_arguments(tmp_path), "--dry-run"]
    first, first_payload = invoke(environment, tmp_path, *arguments)
    second, second_payload = invoke(environment, tmp_path, *arguments)
    assert first.returncode == second.returncode == 0
    assert first_payload == second_payload
    assert first_payload["status"] == "planned"
    persisted_objects = json.loads(state_path.read_text())["objects"]
    assert (
        persisted_objects[f"{FOLDER}/{CANDIDATE}"] == initial[f"{FOLDER}/{CANDIDATE}"]
    )
    assert persisted_objects[LOCK_PATH].get("lock_value", "") == ""
    assert not (tmp_path / "manifests/promotion.json").exists()


def test_actual_go_evidence_is_accepted_by_real_promotion_parser(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    initial = {f"{FOLDER}/{CANDIDATE}": template()}
    write_state(state_path, initial)
    evidence_directory = EVIDENCE_ROOT / tmp_path.name
    evidence_directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    evidence_path = evidence_directory / "go-evidence.json"
    generated = subprocess.run(
        [
            "go",
            "run",
            "-mod=readonly",
            "./tests/go-evidence-fixture",
            str(evidence_path),
        ],
        cwd=ROOT,
        env={**os.environ, "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off"},
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    assert generated.returncode == 0, generated.stderr
    profile_path = evidence_directory / "profile.yaml"
    profile_path.write_text((ROOT / "packer-profile.example.yaml").read_text())
    profile_path.chmod(0o600)
    arguments = [
        CANDIDATE,
        "--validation-evidence",
        str(evidence_path),
        "--profile-file",
        str(profile_path),
        "--promotion-time",
        "20260803T130000Z",
        "--record-path",
        str(tmp_path / "promotion.json"),
        "--dry-run",
    ]
    result, payload = invoke(environment, tmp_path, *arguments)
    assert result.returncode == 0, payload
    assert payload["status"] == "planned"
    assert (
        json.loads(state_path.read_text())["objects"][f"{FOLDER}/{CANDIDATE}"]
        == initial[f"{FOLDER}/{CANDIDATE}"]
    )
    assert mutation_log.read_text() == ""


def test_first_promotion_retains_candidate_and_writes_provenance(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, _log_path = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    record_path = tmp_path / "manifests/promotion.json"
    record_path.parent.mkdir(exist_ok=True)
    record_path.write_text("previous record\n")
    record_path.chmod(0o600)
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 0
    objects = json.loads(state_path.read_text())["objects"]
    assert objects[f"{FOLDER}/{CANDIDATE}"] == template()
    assert objects[f"{FOLDER}/{GOLDEN}"] == template()
    assert objects[LOCK_PATH]["lock_value"] == ""
    assert payload["status"] == "promoted"
    assert payload["previous_golden"] is None
    record = json.loads(record_path.read_text())
    assert record == payload
    assert record["candidate"] == CANDIDATE
    assert record["run_id"] == "run-alpha-01"
    assert record["golden"] == GOLDEN
    assert record["rollback_status"] == "not_needed"
    wal_path = record_path.with_name(record_path.name + ".lock-wal-v3.json")
    assert set(record_path.parent.iterdir()) == {record_path, wal_path}
    wal = json.loads(wal_path.read_text())
    assert wal["state"] == "resolved"
    assert wal["restored_change_version"] == "10xr"
    assert record_path.stat().st_mode & 0o777 == 0o600


def test_promotion_clones_from_validated_candidate_moref(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    result, _ = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 0
    mutations = [json.loads(line) for line in mutation_log.read_text().splitlines()]
    clone = next(arguments for arguments in mutations if arguments[0] == "vm.clone")
    assert clone[clone.index("-vm") + 1] == "vm-101"
    assert CANDIDATE not in clone


def test_live_provider_marker_mismatch_blocks_promotion(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    environment["FAKE_PROVIDER_MARKER_OVERRIDE"] = "{}"
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 2
    assert payload["error"]["code"] == "evidence_mismatch"
    assert mutation_log.read_text() == ""


@pytest.mark.parametrize("mutation", ["change_version", "marker", "lock"])
def test_candidate_mutation_during_clone_destroys_temporary_before_golden_changes(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path, mutation: str
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    environment["FAKE_MUTATE_SOURCE_AFTER_CLONE"] = mutation
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 1
    assert payload["error"]["code"] == "candidate_changed"
    objects = json.loads(state_path.read_text())["objects"]
    assert set(objects) == {f"{FOLDER}/{CANDIDATE}", LOCK_PATH}
    mutations = [json.loads(line)[0] for line in mutation_log.read_text().splitlines()]
    assert mutations == ["vm.clone", "vm.destroy"]


def test_existing_authority_lock_rejects_promotion_before_clone_mutation(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    state = json.loads(state_path.read_text())
    state["objects"][LOCK_PATH]["lock_value"] = "foreign-owner"
    state_path.write_text(json.dumps(state))
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 2
    assert payload["error"]["code"] == "lock_vm_unavailable"
    assert mutation_log.read_text() == ""


def test_external_lock_never_touches_candidate_annotation(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, _mutation_log = govc_environment
    candidate = {**template(), "annotation": "operator notes\nwith exact bytes"}
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": candidate})
    result, _payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 0
    restored = json.loads(state_path.read_text())["objects"][f"{FOLDER}/{CANDIDATE}"]
    assert restored["annotation"] == candidate["annotation"]


def test_lock_release_failure_returns_recovery_without_success(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, _mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    environment["FAKE_LOCK_FAIL"] = "release"
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 1
    assert payload["status"] == "lock_release_failed"
    recovery = Path(payload["lock_recovery_path"])
    assert recovery.is_file()
    assert recovery.stat().st_mode & 0o777 == 0o600
    persisted = json.loads(state_path.read_text())
    assert persisted["objects"][f"{FOLDER}/{CANDIDATE}"].get("annotation", "") == ""
    assert (
        "dedicated-lock-vm-extra-config-v3"
        in persisted["objects"][LOCK_PATH]["lock_value"]
    )
    recovery_payload = json.loads(recovery.read_text())
    assert "lease" not in recovery_payload
    assert recovery_payload["lock_authority_moref"] == "vm-100"


def test_forward_deadline_expiry_does_not_expire_rollback_budget(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {})
    promoter = load_promoter()
    previous = os.environ.copy()
    os.environ.update(environment)
    try:
        executable = environment["PATH"].split(os.pathsep)[0] + "/govc"
        forward = promoter.Govc(executable, 30)
        forward.deadline = time.monotonic() - 1
        with pytest.raises(promoter.PromotionError, match="deadline expired"):
            forward.run("vm.destroy", "/never", error_code="forward_expired")
        rollback = promoter.Govc(executable, 300)
        with pytest.raises(promoter.PromotionError, match="operation failed"):
            rollback.run("vm.destroy", "/missing", error_code="rollback_failed")
        assert time.monotonic() < rollback.deadline
    finally:
        os.environ.clear()
        os.environ.update(previous)
    assert json.loads(mutation_log.read_text().splitlines()[-1])[0] == "vm.destroy"


def test_forward_timeout_after_rotation_uses_independent_rollback_budget(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    write_state(
        state_path,
        {f"{FOLDER}/{CANDIDATE}": template(), f"{FOLDER}/{GOLDEN}": template()},
    )
    environment["FAKE_GOVC_STALL_AFTER_ROTATION"] = "1"
    started = time.monotonic()
    result, payload = invoke(
        environment,
        tmp_path,
        *promotion_arguments(tmp_path),
        "--operation-timeout-seconds",
        "60",
        "--rollback-timeout-seconds",
        "30",
    )
    assert result.returncode == 1
    assert payload["rollback_status"] == "succeeded"
    assert time.monotonic() - started < 34
    mutations = [json.loads(line) for line in mutation_log.read_text().splitlines()]
    assert [entry[0] for entry in mutations].count("object.rename") >= 2


def test_ineligible_existing_golden_is_rejected_before_any_mutation(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    initial = {
        f"{FOLDER}/{CANDIDATE}": template(),
        f"{FOLDER}/{GOLDEN}": {"template": False, "power_state": "poweredOff"},
    }
    write_state(state_path, initial)
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 2
    assert payload["error"]["code"] == "ineligible_template"
    persisted = json.loads(state_path.read_text())["objects"]
    assert all(persisted.get(key) == value for key, value in initial.items())
    assert mutation_log.read_text() == ""
    assert not (tmp_path / "manifests/promotion.json").exists()


def test_existing_golden_is_rotated_and_only_one_previous_is_retained(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, _log_path = govc_environment
    stale = f"{FOLDER}/{GOLDEN}-previous-20260802T130000Z"
    write_state(
        state_path,
        {
            f"{FOLDER}/{CANDIDATE}": template(),
            f"{FOLDER}/{GOLDEN}": template(),
            stale: template(),
        },
    )
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 0
    objects = json.loads(state_path.read_text())["objects"]
    previous = f"{FOLDER}/{GOLDEN}-previous-20260803T130000Z"
    assert set(objects) == {
        f"{FOLDER}/{CANDIDATE}",
        f"{FOLDER}/{GOLDEN}",
        previous,
        LOCK_PATH,
    }
    assert stale not in objects
    assert payload["previous_golden"] == Path(previous).name


@pytest.mark.parametrize(
    ("failures", "rollback"),
    [({"clone": 1}, "not_needed"), ({f"rename:{GOLDEN}": 1}, "succeeded")],
)
def test_clone_or_promotion_failure_has_bounded_cleanup_or_rollback(
    govc_environment: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    failures: dict[str, int],
    rollback: str,
):
    environment, state_path, _log_path = govc_environment
    initial = {
        f"{FOLDER}/{CANDIDATE}": template(),
        f"{FOLDER}/{GOLDEN}": template(),
    }
    write_state(state_path, initial, failures)
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 1
    objects = json.loads(state_path.read_text())["objects"]
    assert f"{FOLDER}/{CANDIDATE}" in objects
    assert f"{FOLDER}/{GOLDEN}" in objects
    assert payload["rollback_status"] == rollback


def test_rollback_failure_is_reported_without_hiding_original_failure(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, _log_path = govc_environment
    write_state(
        state_path,
        {f"{FOLDER}/{CANDIDATE}": template(), f"{FOLDER}/{GOLDEN}": template()},
        {f"rename:{GOLDEN}": 2},
    )
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 1
    assert payload["error"]["code"] == "promotion_rename_failed"
    assert payload["rollback_status"] == "failed"
    assert payload["rollback_error"]["code"] == "rollback_previous_golden_failed"
    assert (tmp_path / "manifests/promotion.json").exists()


@pytest.mark.parametrize(
    "candidate",
    [
        "../escape-candidate-20260803T120000Z-run-alpha-01",
        "linux/test-candidate-20260803T120000Z-run-alpha-01",
        "linux-candidate-20260803T120000Z-.hidden",
        "linux-candidate-20260803T120000Z-run\nnewline",
        "linux-candidate-20261303T120000Z-run-alpha-01",
        "linux-golden",
    ],
)
def test_invalid_candidate_names_are_rejected_before_govc(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path, candidate: str
):
    environment, state_path, log_path = govc_environment
    write_state(state_path, {})
    result, payload = invoke(environment, tmp_path, candidate, "--dry-run")
    assert result.returncode == 2
    assert payload["error"]["code"] == "invalid_candidate"
    assert log_path.read_text() == ""


def test_candidate_golden_mismatch_is_rejected(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, log_path = govc_environment
    write_state(state_path, {})
    result, payload = invoke(
        environment, tmp_path, CANDIDATE, "--golden", "linux-rhel-9-golden", "--dry-run"
    )
    assert result.returncode == 2
    assert payload["error"]["code"] == "golden_mismatch"
    assert log_path.read_text() == ""


def test_absent_candidate_and_govc_secret_output_are_redacted(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, _log_path = govc_environment
    write_state(state_path, {})
    result, payload = invoke(
        environment, tmp_path, *promotion_arguments(tmp_path), "--dry-run"
    )
    assert result.returncode == 2
    assert payload["error"]["code"] == "template_not_found"

    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()}, {"clone": 1})
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 1
    assert payload["error"]["code"] == "clone_failed"
    record = tmp_path / "manifests/promotion.json"
    if record.exists():
        assert SECRET not in record.read_text()


def test_stalled_govc_is_bounded_and_redacted(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    environment["FAKE_GOVC_STALL"] = "1"
    started = time.monotonic()
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 2
    assert payload["error"]["code"] == "inventory_lookup_failed"
    assert time.monotonic() - started < 33
    assert mutation_log.read_text() == ""


@pytest.mark.parametrize(
    "candidate_state",
    [
        {"template": False, "power_state": "poweredOff"},
        {"template": True, "power_state": "poweredOn"},
    ],
)
def test_ineligible_candidate_is_rejected_before_mutation(
    govc_environment: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    candidate_state: dict[str, object],
):
    environment, state_path, _log_path = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": candidate_state})
    result, payload = invoke(
        environment, tmp_path, *promotion_arguments(tmp_path), "--dry-run"
    )
    assert result.returncode == 2
    assert payload["error"]["code"] == "ineligible_template"
    assert (
        json.loads(state_path.read_text())["objects"][f"{FOLDER}/{CANDIDATE}"]
        == candidate_state
    )


def test_unsafe_connection_environment_is_rejected_without_leaking_secrets(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, log_path = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    environment["GOVC_URL"] = f"https://user:{SECRET}@vcenter.example.test/sdk"
    result, payload = invoke(
        environment, tmp_path, *promotion_arguments(tmp_path), "--dry-run"
    )
    assert result.returncode == 2
    assert payload["error"]["code"] == "unsafe_environment"
    assert log_path.read_text() == ""


def test_missing_validation_evidence_is_rejected_before_govc(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    initial = {f"{FOLDER}/{CANDIDATE}": template()}
    write_state(state_path, initial)
    result, payload = invoke(
        environment,
        tmp_path,
        CANDIDATE,
        "--promotion-time",
        "20260803T130000Z",
    )
    assert result.returncode == 2
    assert payload["error"]["code"] == "missing_evidence"
    persisted = json.loads(state_path.read_text())["objects"]
    assert all(persisted.get(key) == value for key, value in initial.items())
    assert mutation_log.read_text() == ""


@pytest.mark.parametrize(
    ("field", "value", "error_code"),
    [
        (
            "candidate",
            "linux-rhel-9-candidate-20260803T120000Z-run-alpha-01",
            "evidence_mismatch",
        ),
        ("run_id", "different-run", "evidence_mismatch"),
        ("candidate_build_timestamp", "20260803T120001Z", "evidence_mismatch"),
        ("golden", "linux-rhel-9-golden", "evidence_mismatch"),
        ("validated_at", "20260803T110000Z", "evidence_mismatch"),
        ("validation_type", "in-guest-marker", "evidence_mismatch"),
        ("schema_version", True, "evidence_mismatch"),
    ],
)
def test_mismatched_validation_evidence_never_reaches_govc(
    govc_environment: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    field: str,
    value: object,
    error_code: str,
):
    environment, state_path, mutation_log = govc_environment
    initial = {f"{FOLDER}/{CANDIDATE}": template()}
    write_state(state_path, initial)
    arguments = promotion_arguments(tmp_path)
    evidence_path = Path(arguments[arguments.index("--validation-evidence") + 1])
    evidence = json.loads(evidence_path.read_text())
    evidence[field] = value
    evidence_path.write_text(
        json.dumps(evidence, separators=(",", ":"), sort_keys=True) + "\n"
    )
    result, payload = invoke(environment, tmp_path, *arguments)
    assert result.returncode == 2
    assert payload["error"]["code"] == error_code
    persisted = json.loads(state_path.read_text())["objects"]
    assert all(persisted.get(key) == value for key, value in initial.items())
    assert mutation_log.read_text() == ""


def test_hash_looking_clone_name_with_wrong_candidate_digest_is_rejected(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    arguments = promotion_arguments(tmp_path)
    evidence_path = Path(arguments[arguments.index("--validation-evidence") + 1])
    evidence = json.loads(evidence_path.read_text())
    tampered = re.sub(
        r"(?<=r102-v-)[a-f0-9]{40}", "f" * 40, evidence["validation_clone"]
    )
    evidence["validation_clone"] = tampered
    evidence["clone_identity"]["name"] = tampered
    evidence["control_clone_identity"]["name"] = tampered + "c"
    evidence_path.write_text(
        json.dumps(evidence, separators=(",", ":"), sort_keys=True) + "\n"
    )

    result, payload = invoke(environment, tmp_path, *arguments)

    assert result.returncode == 2
    assert payload["error"]["code"] == "evidence_mismatch"
    assert mutation_log.read_text() == ""


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        (None, "schema_version", 1),
        (None, "schema_version", 2),
        (None, "cleanup", "cleanup_unverified"),
        (None, "machine_id_valid", False),
        (None, "seal_attestation_valid", False),
        ("guest", "ipv4_agreement", False),
        ("guest", "guest_ipv4", "192.0.2.11"),
        ("guest", "cloud_init_version", "20.4"),
        ("accounts", "build_no_sudo", False),
        ("candidate_identity", "moref", 101),
        ("candidate_identity", "change_version", ""),
        ("control_clone_identity", "moref", "not-a-moref"),
        (None, "control_machine_id_sha256", "not-a-hash"),
        (None, "machine_id_unique", False),
        ("targets", "network_moref", "not-a-moref"),
        ("timings_ms", "cleanup_ms", True),
        ("checks", "build_credentials_rejected", False),
    ],
)
def test_schema_v3_proof_fields_are_mandatory_before_govc(
    govc_environment: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    section: str | None,
    field: str,
    value: object,
):
    environment, state_path, mutation_log = govc_environment
    initial = {f"{FOLDER}/{CANDIDATE}": template()}
    write_state(state_path, initial)
    arguments = promotion_arguments(tmp_path)
    evidence_path = Path(arguments[arguments.index("--validation-evidence") + 1])
    evidence = json.loads(evidence_path.read_text())
    target = evidence if section is None else evidence[section]
    target[field] = value
    evidence_path.write_text(
        json.dumps(evidence, separators=(",", ":"), sort_keys=True) + "\n"
    )
    result, payload = invoke(environment, tmp_path, *arguments)
    assert result.returncode == 2
    assert payload["error"]["code"] in {"evidence_mismatch", "invalid_evidence"}
    persisted = json.loads(state_path.read_text())["objects"]
    assert all(persisted.get(key) == value for key, value in initial.items())
    assert mutation_log.read_text() == ""


def test_resolved_validation_wal_is_required_before_provider_contact(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    arguments = promotion_arguments(tmp_path)
    evidence_path = Path(arguments[arguments.index("--validation-evidence") + 1])
    wal_path = evidence_path.with_name(evidence_path.name + ".lock-wal-v3.json")
    wal = json.loads(wal_path.read_text())
    wal["state"] = "acquired"
    wal_path.write_text(json.dumps(wal, separators=(",", ":"), sort_keys=True) + "\n")

    result, payload = invoke(environment, tmp_path, *arguments)

    assert result.returncode == 2
    assert payload["error"]["code"] == "evidence_mismatch"
    assert mutation_log.read_text() == ""


@pytest.mark.parametrize("hazard", ["missing", "unknown", "old-schema"])
def test_promotion_profile_requires_strict_schema_2_lock_authority_before_provider(
    govc_environment: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    hazard: str,
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    arguments = promotion_arguments(tmp_path)
    profile_path = Path(arguments[arguments.index("--profile-file") + 1])
    profile = profile_path.read_text()
    if hazard == "missing":
        profile = (
            "\n".join(
                line
                for line in profile.splitlines()
                if not line.startswith("validation_lock_vm:")
            )
            + "\n"
        )
    elif hazard == "unknown":
        profile += "unknown_field: true\n"
    else:
        profile = profile.replace("schema_version: 2", "schema_version: 1", 1)
    profile_path.write_text(profile)

    result, payload = invoke(environment, tmp_path, *arguments)

    assert result.returncode == 2
    assert payload["error"]["code"] == "invalid_profile"
    assert mutation_log.read_text() == ""


def test_production_paths_contain_no_candidate_annotation_lock_calls() -> None:
    validator = (ROOT / "internal/validation/validation.go").read_text()
    promoter = PROMOTE.read_text()
    assert "CASAnnotation" not in validator
    assert "vmlock.Prepare(" not in validator
    assert "prepare-acquire" not in promoter
    assert "owned_annotation" not in promoter


def test_replaced_same_name_candidate_rejects_replayed_evidence_without_mutation(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, mutation_log = govc_environment
    replacement = template()
    replacement["artifact_identity"] = {
        "bios_uuid": "42000000-0000-0000-0000-000000000099",
        "instance_uuid": "50000000-0000-0000-0000-000000000099",
        "moref": "vm-999",
    }
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": replacement})
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 2
    assert payload["error"]["code"] == "evidence_mismatch"
    assert mutation_log.read_text() == ""


@pytest.mark.parametrize(
    "unsafe_kind", ["mode", "symlink", "parent_mode", "parent_symlink", "noncanonical"]
)
def test_unsafe_validation_evidence_never_reaches_govc(
    govc_environment: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    unsafe_kind: str,
):
    environment, state_path, mutation_log = govc_environment
    initial = {f"{FOLDER}/{CANDIDATE}": template()}
    write_state(state_path, initial)
    arguments = promotion_arguments(tmp_path)
    evidence_index = arguments.index("--validation-evidence") + 1
    evidence_path = Path(arguments[evidence_index])
    if unsafe_kind == "mode":
        evidence_path.chmod(0o644)
    elif unsafe_kind == "symlink":
        target = evidence_path.with_name("evidence-target.json")
        evidence_path.rename(target)
        evidence_path.symlink_to(target)
    elif unsafe_kind == "parent_mode":
        evidence_path.parent.chmod(0o770)
    elif unsafe_kind == "parent_symlink":
        target = evidence_path.parent.with_name(f"{evidence_path.parent.name}-target")
        evidence_path.parent.rename(target)
        evidence_path.parent.symlink_to(target, target_is_directory=True)
    else:
        document = json.loads(evidence_path.read_text())
        evidence_path.write_text(json.dumps(document, indent=2) + "\n")
    result, payload = invoke(environment, tmp_path, *arguments)
    assert result.returncode == 2
    assert payload["error"]["code"] in {"unsafe_evidence", "invalid_evidence"}
    persisted = json.loads(state_path.read_text())["objects"]
    assert all(persisted.get(key) == value for key, value in initial.items())
    assert mutation_log.read_text() == ""


@pytest.mark.parametrize("offset", [timedelta(hours=-2), timedelta(minutes=5)])
def test_stale_or_future_evidence_is_rejected_without_mutation(
    govc_environment: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    offset: timedelta,
):
    environment, state_path, mutation_log = govc_environment
    initial = {f"{FOLDER}/{CANDIDATE}": template()}
    write_state(state_path, initial)
    arguments = promotion_arguments(tmp_path)
    evidence_path = Path(arguments[arguments.index("--validation-evidence") + 1])
    evidence = json.loads(evidence_path.read_text())
    evidence["validated_at"] = (datetime.now(timezone.utc) + offset).strftime(
        "%Y%m%dT%H%M%SZ"
    )
    evidence_path.write_text(
        json.dumps(evidence, separators=(",", ":"), sort_keys=True) + "\n"
    )
    result, payload = invoke(environment, tmp_path, *arguments)
    assert result.returncode == 2
    assert payload["error"]["code"] == "evidence_mismatch"
    persisted = json.loads(state_path.read_text())["objects"]
    assert all(persisted.get(key) == value for key, value in initial.items())
    assert mutation_log.read_text() == ""


@pytest.mark.parametrize("seconds", ["299", "86401", "true"])
def test_evidence_age_override_is_bounded_before_govc(
    govc_environment: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    seconds: str,
):
    environment, state_path, mutation_log = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    result, payload = invoke(
        environment,
        tmp_path,
        *promotion_arguments(tmp_path),
        "--max-evidence-age-seconds",
        seconds,
    )
    assert result.returncode == 2
    assert payload["error"]["code"] == "invalid_cli"
    assert mutation_log.read_text() == ""


def test_evidence_reader_uses_validated_descriptor_and_openat_traversal() -> None:
    source = PROMOTE.read_text()
    assert "dir_fd=directory" in source
    assert "os.O_NOFOLLOW" in source
    assert "metadata = os.fstat(descriptor)" in source
    assert "with os.fdopen(descriptor" in source


def test_same_second_builds_have_distinct_candidate_names(tmp_path: Path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    names = tmp_path / "names"
    names.mkdir()
    fake_packer = bin_dir / "packer"
    fake_packer.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib\n"
        "name = f\"linux-test-candidate-{os.environ['PKR_VAR_packer_build_timestamp']}-"
        "{os.environ['PKR_VAR_packer_run_id']}\"\n"
        "(pathlib.Path(os.environ['PACKER_TEST_NAMES']) / name).touch()\n"
    )
    fake_packer.chmod(0o755)
    state = tmp_path / "state"
    environment = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "PACKER_BUILD_TIMESTAMP": "20260803T120000Z",
        "PACKER_TEST_NAMES": str(names),
    }
    command = [
        str(RUN),
        "--artifacts",
        str(state / "artifacts"),
        "--manifests",
        str(state / "manifests"),
        "--logs",
        str(state / "logs/packer.log"),
        "--cache",
        str(state / "cache"),
        "--runtime",
        str(state / "runtime"),
        "--configuration",
        str(state / "config"),
        "--",
        "build",
    ]
    runs = [subprocess.Popen(command, env=environment) for _ in range(2)]
    assert [run.wait() for run in runs] == [0, 0]
    candidates = sorted(path.name for path in names.iterdir())
    assert len(candidates) == len(set(candidates)) == 2
    assert all("-candidate-20260803T120000Z-" in name for name in candidates)


def test_all_27_templates_implement_candidate_naming_contract():
    templates = [
        path
        for path in (ROOT / "builds").glob("**/*.pkr.hcl")
        if 'post-processor "manifest"' in path.read_text()
    ]
    assert len(templates) == 27
    for path in templates:
        source = path.read_text()
        assert 'variable "packer_build_timestamp"' in source, path
        assert 'variable "packer_run_id"' in source, path
        vm_names = [
            line
            for line in source.splitlines()
            if line.strip().startswith("vm_name") and ' = "' in line
        ]
        assert vm_names, path
        assert all(
            "-candidate-${var.packer_build_timestamp}-${var.packer_run_id}" in line
            and "${local.build_version}" not in line
            for line in vm_names
        ), path

    pkrvars = list(ROOT.glob("**/*.pkrvars.hcl"))
    assert all("packer_build_timestamp" not in path.read_text() for path in pkrvars)
    assert all("packer_run_id" not in path.read_text() for path in pkrvars)


def test_supported_candidate_build_entry_points_use_force():
    expected_build_commands = {
        "build.sh": 1,
        "build-ci.tmpl": 1,
        ".gitlab-ci.yml": 1,
        "docs/getting-started/build.md": 1,
    }
    for relative, expected_count in expected_build_commands.items():
        source = (ROOT / relative).read_text()
        build_commands = [
            line
            for line in source.splitlines()
            if "packer-run" in line and "-- build" in line
        ]
        assert len(build_commands) == expected_count, relative
        expected_policy = (
            "cleanup" if relative in {"build-ci.tmpl", ".gitlab-ci.yml"} else "ask"
        )
        assert all(
            f"-- build -force -on-error={expected_policy}" in line
            for line in build_commands
        )


def test_promotion_and_golden_operations_never_invoke_packer_force():
    source = PROMOTE.read_text()
    assert "-force" not in source
    assert '["packer"' not in source


def test_validator_wrapper_is_offline_and_fails_clearly_without_module_cache(
    tmp_path: Path,
):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    environment_log = tmp_path / "go-environment.json"
    fake_go = bin_dir / "go"
    fake_go.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib, sys\n"
        "pathlib.Path(os.environ['GO_ENV_LOG']).write_text(json.dumps(dict(os.environ), sort_keys=True))\n"
        "raise SystemExit(1)\n"
    )
    fake_go.chmod(0o755)
    environment = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "GO_ENV_LOG": str(environment_log),
        "GOPROXY": "https://network.example.invalid",
        "GOSUMDB": "sum.example.invalid",
        "GOFLAGS": "-mod=mod",
        "GOPRIVATE": "secret.example.invalid",
        "GOVC_PASSWORD": "govc-secret-canary",
        "INFISICAL_TOKEN": "infisical-secret-canary",
    }
    result = subprocess.run(
        [str(VALIDATE), "plan"],
        env=environment,
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 69
    assert result.stdout == ""
    assert (
        result.stderr
        == "validate-template: pinned Go modules are unavailable in the local module cache\n"
    )
    child = json.loads(environment_log.read_text())
    assert child["GOPROXY"] == "off"
    assert child["GOSUMDB"] == "off"
    assert child["GOTOOLCHAIN"] == "local"
    assert "GOFLAGS" not in child
    assert "GOPRIVATE" not in child
    assert "GOVC_PASSWORD" not in child
    assert "INFISICAL_TOKEN" not in child


def test_fixed_guest_python_validator_is_valid_and_non_interpolated():
    source = (ROOT / "internal/validation/guestcheck/ssh.go").read_text()
    script = source.split("const validationScript = `", 1)[1].split("`\n", 1)[0]
    ast.parse(script)
    assert 'session.Run("sudo -n python3 -")' in source
    assert "@BUILD@" not in script
    assert "@ANSIBLE@" not in script
    assert "|| true" not in script
    assert "listing.returncode==1" in script
    assert 'listing.stdout==""' in script
    assert "is not allowed to run sudo" in script

    parsed = ast.parse(script)
    function = next(
        node
        for node in parsed.body
        if isinstance(node, ast.FunctionDef) and node.name == "sudo_denied"
    )
    namespace = {"re": __import__("re")}
    exec(  # noqa: S102 - execute only the extracted, repository-owned function AST.
        compile(ast.Module(body=[function], type_ignores=[]), "<sudo-test>", "exec"),
        namespace,
    )
    denied = namespace["sudo_denied"]
    exact = "sudo: User packer is not allowed to run sudo on rhel.example.\n"
    assert denied(
        "packer", types.SimpleNamespace(returncode=1, stdout="", stderr=exact)
    )
    assert not denied(
        "packer",
        types.SimpleNamespace(
            returncode=0, stdout="(ALL) NOPASSWD: /bin/systemctl\n", stderr=""
        ),
    )
    assert not denied(
        "packer",
        types.SimpleNamespace(
            returncode=1, stdout="", stderr="sudo: usuario no autorizado\n"
        ),
    )
    assert not denied(
        "packer",
        types.SimpleNamespace(returncode=127, stdout="", stderr="sudo: not found\n"),
    )
