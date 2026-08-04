from __future__ import annotations

import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROMOTE = ROOT / "scripts/promote-template"
RUN = ROOT / "scripts/packer-run"
CANDIDATE = "linux-ubuntu-24.04-candidate-20260803T120000Z-run-alpha-01"
BASE = "linux-ubuntu-24.04"
GOLDEN = f"{BASE}-golden"
FOLDER = "/dc/vm/templates"
SECRET = "password-secret-canary"
EVIDENCE_ROOT = ROOT / ".test-validation-evidence"

FAKE_GOVC = r"""#!/usr/bin/env python3
import fnmatch
import json
import os
import pathlib
import sys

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
    if item is None:
        raise SystemExit(1)
    identity = item.get("artifact_identity", {
        "bios_uuid": "42000000-0000-0000-0000-000000000001",
        "instance_uuid": "50000000-0000-0000-0000-000000000001",
        "moref": "vm-101",
    })
    print(json.dumps({"VirtualMachines": [{"Name": pathlib.PurePosixPath(path).name,
        "Self": {"Value": identity["moref"]},
        "Config": {"Template": item["template"], "Uuid": identity["bios_uuid"],
        "InstanceUuid": identity["instance_uuid"]},
        "Runtime": {"PowerState": item["power_state"]}}]}))
elif command == "vm.clone":
    log_mutation()
    fail("clone")
    source = args[args.index("-vm") + 1]
    folder = args[args.index("-folder") + 1]
    target = args[-1]
    if source not in state["objects"]:
        raise SystemExit(1)
    state["objects"][f"{folder}/{target}"] = {"template": False, "power_state": "poweredOff"}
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
    }
    return environment, state_path, log_path


def write_state(
    path: Path, objects: dict[str, object], failures: dict[str, int] | None = None
):
    path.write_text(json.dumps({"failures": failures or {}, "objects": objects}))


def invoke(
    environment: dict[str, str],
    tmp_path: Path,
    *arguments: str,
) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
    result = subprocess.run(
        [str(PROMOTE), *arguments],
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )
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
    evidence = {
        "artifact_identity": {
            "bios_uuid": "42000000-0000-0000-0000-000000000001",
            "instance_uuid": "50000000-0000-0000-0000-000000000001",
            "moref": "vm-101",
        },
        "candidate": CANDIDATE,
        "candidate_build_timestamp": "20260803T120000Z",
        "checks": {
            "build_credentials_rejected": True,
            "first_boot_completed": True,
            "operational_access_confirmed": True,
        },
        "golden": GOLDEN,
        "run_id": "run-alpha-01",
        "schema_version": 1,
        "validated_at": validated_at,
        "validation_clone": f"{CANDIDATE}-validation",
        "validation_type": "external-disposable-clone-first-boot",
    }
    evidence_path.write_text(
        json.dumps(evidence, separators=(",", ":"), sort_keys=True) + "\n"
    )
    evidence_path.chmod(0o600)
    return [
        CANDIDATE,
        "--validation-evidence",
        str(evidence_path),
        "--promotion-time",
        "20260803T130000Z",
        "--record-path",
        str(tmp_path / "manifests/promotion.json"),
    ]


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
    assert json.loads(state_path.read_text())["objects"] == initial
    assert not (tmp_path / "manifests").exists()


def test_first_promotion_retains_candidate_and_writes_provenance(
    govc_environment: tuple[dict[str, str], Path, Path], tmp_path: Path
):
    environment, state_path, _log_path = govc_environment
    write_state(state_path, {f"{FOLDER}/{CANDIDATE}": template()})
    record_path = tmp_path / "manifests/promotion.json"
    record_path.parent.mkdir()
    record_path.write_text("previous record\n")
    result, payload = invoke(environment, tmp_path, *promotion_arguments(tmp_path))
    assert result.returncode == 0
    objects = json.loads(state_path.read_text())["objects"]
    assert objects == {
        f"{FOLDER}/{CANDIDATE}": template(),
        f"{FOLDER}/{GOLDEN}": template(),
    }
    assert payload["status"] == "promoted"
    assert payload["previous_golden"] is None
    record = json.loads(record_path.read_text())
    assert record == payload
    assert record["candidate"] == CANDIDATE
    assert record["run_id"] == "run-alpha-01"
    assert record["golden"] == GOLDEN
    assert record["rollback_status"] == "not_needed"
    assert list(record_path.parent.iterdir()) == [record_path]
    assert record_path.stat().st_mode & 0o777 == 0o600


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
    assert json.loads(state_path.read_text())["objects"] == initial
    assert mutation_log.read_text() == ""
    assert not (tmp_path / "manifests").exists()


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
    assert set(objects) == {f"{FOLDER}/{CANDIDATE}", f"{FOLDER}/{GOLDEN}", previous}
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
    assert json.loads(state_path.read_text())["objects"] == {
        f"{FOLDER}/{CANDIDATE}": candidate_state
    }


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
    assert json.loads(state_path.read_text())["objects"] == initial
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
    assert json.loads(state_path.read_text())["objects"] == initial
    assert mutation_log.read_text() == ""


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
    assert json.loads(state_path.read_text())["objects"] == initial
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
    assert json.loads(state_path.read_text())["objects"] == initial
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
        assert all("-- build -force -on-error=ask" in line for line in build_commands)


def test_promotion_and_golden_operations_never_invoke_packer_force():
    source = PROMOTE.read_text()
    assert "-force" not in source
    assert '["packer"' not in source
