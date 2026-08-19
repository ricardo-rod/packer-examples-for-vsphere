from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "scripts/packer-state"
RUN = ROOT / "scripts/packer-run"
STATE_ENV = {
    "PACKER_ARTIFACTS_DIR",
    "PACKER_MANIFESTS_DIR",
    "PACKER_LOG",
    "PACKER_LOG_PATH",
    "PACKER_LOG_TIMESTAMP",
    "PACKER_LOG_SECRET_FILTER",
    "PACKER_PLUGIN_PATH",
    "PACKER_DEBUG",
    "PACKER_AZURE_DEBUG_LOG",
    "PACKER_CACHE_DIR",
    "PACKER_BUILD_TIMESTAMP",
    "PACKER_CONFIG_DIR",
    "PACKER_RUN_ID",
    "PACKER_STATE_PROJECT_CONFIG",
    "PKR_VAR_packer_run_id",
    "PKR_VAR_packer_build_timestamp",
    "PKR_VAR_packer_artifacts_dir",
    "PKR_VAR_packer_manifests_dir",
    "TMPDIR",
}


def isolated_env(**values: str) -> dict[str, str]:
    environment = {
        key: value for key, value in os.environ.items() if key not in STATE_ENV
    }
    environment.update(values)
    return environment


def invoke(*arguments: str, env: dict[str, str] | None = None, cwd: Path = ROOT):
    result = subprocess.run(
        [str(STATE), *arguments],
        cwd=cwd,
        env=isolated_env() if env is None else env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.stderr == ""
    payload = json.loads(result.stdout)
    assert (
        result.stdout
        == json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n"
    )
    return result.returncode, payload


def values(payload: dict[str, object]) -> dict[str, str]:
    paths = payload["result"]["paths"]
    return {field: item["value"] for field, item in paths.items()}


def state_arguments(root: Path, *, logs: bool = True) -> list[str]:
    arguments = [
        "--artifacts",
        str(root / "data/artifacts"),
        "--manifests",
        str(root / "data/manifests"),
        "--cache",
        str(root / "data/cache"),
        "--runtime",
        str(root / "runtime"),
        "--configuration",
        str(root / "config"),
    ]
    if logs:
        arguments[4:4] = ["--logs", str(root / "data/logs/packer.log")]
    else:
        arguments.append("--no-logs")
    return arguments


def load_state():
    loader = importlib.machinery.SourceFileLoader("packer_state_tests", str(STATE))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def create_plugin_tree(root: Path, name: str = "vsphere") -> tuple[Path, Path]:
    leaf = root / "github.com/vmware" / name
    leaf.mkdir(parents=True)
    for directory in (root, root / "github.com", root / "github.com/vmware", leaf):
        directory.chmod(0o755)
    binary = leaf / f"packer-plugin-{name}_v2.2.0_x5.0_linux_amd64"
    binary.write_bytes(b"verified plugin fixture")
    binary.chmod(0o755)
    checksum = binary.with_name(binary.name + "_SHA256SUM")
    checksum.write_bytes(b"0" * 64)
    checksum.chmod(0o644)
    return binary, checksum


def plugin_metadata(root: Path) -> dict[str, tuple[int, int, int, int, int]]:
    return {
        str(path.relative_to(root)): (
            info.st_ino,
            info.st_uid,
            info.st_mode,
            info.st_nlink,
            info.st_size,
        )
        for path in (root, *root.rglob("*"))
        if (info := path.lstat())
    }


def test_defaults_are_checkout_independent_and_ambient_is_isolated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("PACKER_CACHE_DIR", "/AMBIENT_CANARY")
    monkeypatch.setenv("PACKER_STATE_PROJECT_CONFIG", "/AMBIENT_CANARY")
    status, first = invoke("resolve", cwd=ROOT)
    status_elsewhere, second = invoke("resolve", cwd=tmp_path)
    assert status == status_elsewhere == 0
    assert (
        values(first)
        == values(second)
        == {
            "artifacts": "/srv/iac/packer/data/artifacts",
            "cache": "/srv/iac/packer/data/cache",
            "configuration": "/srv/iac/packer/config",
            "logs": "/srv/iac/packer/data/logs/packer.log",
            "manifests": "/srv/iac/packer/data/manifests",
            "runtime": "/srv/iac/packer/runtime",
        }
    )
    assert "AMBIENT_CANARY" not in json.dumps(first)
    assert first["result"]["logging"] == {"enabled": True}
    assert first["result"]["environment"]["PACKER_LOG"] == "1"
    assert (
        first["result"]["environment"]["PACKER_LOG_PATH"]
        == "/srv/iac/packer/data/logs/packer.log"
    )
    assert first["result"]["plugins"] == {
        "ready": True,
        "source": "disabled",
        "value": None,
    }
    assert "PACKER_PLUGIN_PATH" not in first["result"]["environment"]


def test_precedence_is_explicit_environment_project_default(tmp_path: Path):
    config = tmp_path / "packer-state.json"
    config.write_text(
        json.dumps(
            {
                "paths": {
                    "artifacts": "/project/artifacts",
                    "manifests": "/project/manifests",
                    "logs": "/project/logs/packer.log",
                }
            }
        )
    )
    environment = isolated_env(
        PACKER_STATE_PROJECT_CONFIG=str(config),
        PACKER_ARTIFACTS_DIR="/environment/artifacts",
        PACKER_MANIFESTS_DIR="/environment/manifests",
    )
    status, payload = invoke(
        "resolve",
        "--artifacts",
        "/explicit/artifacts",
        "--project-config",
        str(config),
        env=environment,
    )
    assert status == 0
    paths = payload["result"]["paths"]
    assert paths["artifacts"] == {"source": "explicit", "value": "/explicit/artifacts"}
    assert paths["manifests"] == {
        "source": "environment",
        "value": "/environment/manifests",
    }
    assert paths["logs"] == {"source": "project", "value": "/project/logs/packer.log"}
    assert paths["cache"] == {
        "source": "default",
        "value": "/srv/iac/packer/data/cache",
    }


@pytest.mark.parametrize("command", ["resolve", "evaluate"])
def test_reserved_command_words_are_option_values(command: str, tmp_path: Path):
    root = tmp_path / command
    arguments = state_arguments(root)
    if command == "evaluate":
        arguments.append("--provision")
    status, payload = invoke(command, *arguments)
    assert status == 0
    assert values(payload)["artifacts"] == str(root / "data/artifacts")


@pytest.mark.parametrize(
    "arguments",
    [
        (),
        ("unknown",),
        ("resolve", "--cache"),
        ("resolve", "--unknown", "secret-canary"),
        ("--help",),
    ],
)
def test_every_parser_error_has_the_json_envelope(arguments: tuple[str, ...]):
    status, payload = invoke(*arguments)
    assert status == 2
    assert payload["ok"] is False
    assert set(payload) == {"error", "ok"}
    assert set(payload["error"]) == {"category", "code", "details", "message"}
    assert payload["error"]["category"] == "parse"
    assert "secret-canary" not in json.dumps(payload)


@pytest.mark.parametrize("command", ["resolve", "evaluate"])
def test_logs_and_no_logs_are_mutually_exclusive(command: str, tmp_path: Path):
    status, payload = invoke(
        command,
        "--logs",
        str(tmp_path / "secret-canary.log"),
        "--no-logs",
    )
    assert status == 2
    assert payload["error"] == {
        "category": "parse",
        "code": "invalid_cli",
        "details": {},
        "message": "invalid command line",
    }
    assert "secret-canary" not in json.dumps(payload)


def test_no_logs_ignores_ambient_logging_and_never_touches_log_paths(tmp_path: Path):
    root = tmp_path / "state"
    ambient_log = tmp_path / "ambient-logs/secret.log"
    environment = isolated_env(
        PACKER_LOG="TRACE",
        PACKER_LOG_PATH=str(ambient_log),
        PACKER_LOG_TIMESTAMP="1",
        PACKER_LOG_SECRET_FILTER="0",
        PACKER_DEBUG="1",
        PACKER_AZURE_DEBUG_LOG="1",
    )
    status, payload = invoke(
        "evaluate",
        "--provision",
        *state_arguments(root, logs=False),
        env=environment,
    )
    assert status == 0
    assert payload["result"]["logging"] == {"enabled": False}
    assert payload["result"]["paths"]["logs"] == {
        "source": "disabled",
        "value": None,
    }
    assert str(ambient_log) not in json.dumps(payload)
    assert all(
        not key.startswith("PACKER_LOG")
        and key != "PACKER_DEBUG"
        and not key.startswith("PACKER_DEBUG_")
        and not (key.startswith("PACKER_") and key.endswith("_DEBUG_LOG"))
        for key in payload["result"]["environment"]
    )
    assert not (root / "data/logs").exists()
    assert not ambient_log.parent.exists()
    assert set(payload["result"]["readiness"]["checks"]) == {
        "artifacts",
        "cache",
        "configuration",
        "manifests",
        "runtime",
    }


def test_home_plural_plugins_are_explicit_ready_and_never_provisioned(
    tmp_path: Path,
):
    plugins = tmp_path / "home/ricardo/.config/packer/plugins"
    create_plugin_tree(plugins)
    before = plugin_metadata(plugins)
    state_root = tmp_path / "state"

    status, payload = invoke(
        "evaluate",
        "--provision",
        *state_arguments(state_root, logs=False),
        "--plugins",
        str(plugins),
        env=isolated_env(PACKER_PLUGIN_PATH="/ambient/injection"),
    )

    assert status == 0
    assert payload["result"]["plugins"] == {
        "ready": True,
        "source": "explicit",
        "value": str(plugins),
    }
    assert payload["result"]["environment"]["PACKER_PLUGIN_PATH"] == str(plugins)
    assert "plugins" not in payload["result"]["paths"]
    assert payload["result"]["paths"]["configuration"]["value"] == str(
        state_root / "config"
    )
    assert plugin_metadata(plugins) == before


def test_missing_singular_home_plugin_path_is_rejected(tmp_path: Path):
    plural = tmp_path / "home/ricardo/.config/packer/plugins"
    create_plugin_tree(plural)

    status, payload = invoke("resolve", "--plugins", str(plural.with_name("plugin")))

    assert status == 2
    assert payload["error"]["code"] == "plugins_not_ready"
    assert payload["error"]["details"] == {
        "field": "plugins",
        "ready": False,
        "reason": "missing",
    }
    assert str(plural) not in json.dumps(payload)


@pytest.mark.parametrize(
    "unsafe_kind",
    [
        "root-symlink",
        "component-symlink",
        "binary-symlink",
        "writable-root",
        "writable-directory",
        "writable-binary",
        "executable-checksum",
        "binary-hardlink",
        "checksum-hardlink",
        "special-file",
    ],
)
def test_unsafe_plugin_trees_are_rejected(tmp_path: Path, unsafe_kind: str):
    real_plugins = tmp_path / "real/plugins"
    binary, checksum = create_plugin_tree(real_plugins)
    plugins = real_plugins
    if unsafe_kind == "root-symlink":
        plugins = tmp_path / "linked-plugins"
        plugins.symlink_to(real_plugins, target_is_directory=True)
    elif unsafe_kind == "component-symlink":
        namespace = real_plugins / "github.com/vmware"
        moved = real_plugins / "github.com/real-vmware"
        namespace.rename(moved)
        namespace.symlink_to(moved, target_is_directory=True)
    elif unsafe_kind == "binary-symlink":
        binary.unlink()
        binary.symlink_to(checksum)
    elif unsafe_kind == "writable-root":
        plugins.chmod(0o775)
    elif unsafe_kind == "writable-directory":
        binary.parent.chmod(0o775)
    elif unsafe_kind == "writable-binary":
        binary.chmod(0o775)
    elif unsafe_kind == "executable-checksum":
        checksum.chmod(0o755)
    elif unsafe_kind == "binary-hardlink":
        os.link(binary, binary.with_name("hardlink"))
    elif unsafe_kind == "checksum-hardlink":
        os.link(checksum, checksum.with_name("hardlink"))
    else:
        binary.unlink()
        os.mkfifo(binary, mode=0o755)

    status, payload = invoke("resolve", "--plugins", str(plugins))

    assert status == 2
    assert payload["error"]["code"] == "plugins_not_ready"
    assert payload["error"]["details"]["ready"] is False


def test_foreign_owned_plugin_tree_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    plugins = tmp_path / "plugins"
    create_plugin_tree(plugins)
    state = load_state()
    current_uid = os.getuid()
    monkeypatch.setattr(state.os, "getuid", lambda: current_uid + 1)

    with pytest.raises(state.CliError) as failure:
        state.validate_plugin_tree(str(plugins))

    assert failure.value.code == "plugins_not_ready"
    assert failure.value.details["reason"] == "unsafe_directory"


def test_unbounded_plugin_tree_is_rejected_before_descending(tmp_path: Path):
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    plugins.chmod(0o755)
    state = load_state()
    for index in range(state.MAX_PLUGIN_TREE_ENTRIES + 1):
        directory = plugins / f"host-{index}.example"
        directory.mkdir()
        directory.chmod(0o755)

    status, payload = invoke("resolve", "--plugins", str(plugins))

    assert status == 2
    assert payload["error"]["details"]["reason"] == "tree_limit"


def test_evaluate_provisions_parents_then_probes_writability(tmp_path: Path):
    root = tmp_path / "state"
    arguments = state_arguments(root)
    status, failure = invoke("evaluate", *arguments)
    assert status == 2
    assert failure["error"]["code"] == "state_not_ready"
    status, success = invoke("evaluate", "--provision", *arguments)
    assert status == 0 and success["result"]["readiness"]["ready"] is True
    assert all(
        path.exists()
        for path in (
            root / "data/artifacts",
            root / "data/manifests",
            root / "data/logs",
            root / "data/cache",
            root / "runtime",
            root / "config",
        )
    )


def test_no_logs_state_failure_excludes_logs_and_fails_before_packer(tmp_path: Path):
    blocked = tmp_path / "blocked"
    blocked.write_text("not a directory")
    log_parent = tmp_path / "untouched-logs"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    marker = tmp_path / "packer-called"
    fake_packer = bin_dir / "packer"
    fake_packer.write_text(
        "#!/usr/bin/env python3\n"
        "import os,pathlib\n"
        "pathlib.Path(os.environ['PACKER_TEST_MARKER']).touch()\n"
    )
    fake_packer.chmod(0o755)
    state_args = state_arguments(tmp_path / "state", logs=False)
    state_args[state_args.index(str(tmp_path / "state/data/artifacts"))] = str(
        blocked / "artifacts"
    )
    result = subprocess.run(
        [
            str(RUN),
            *state_args,
            "--",
            "build",
        ],
        env=isolated_env(
            PATH=f"{bin_dir}:{os.environ['PATH']}",
            PACKER_TEST_MARKER=str(marker),
            PACKER_LOG_PATH=str(log_parent / "packer.log"),
        ),
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2
    payload = json.loads(result.stderr)
    assert payload["error"]["code"] == "provision_failed"
    assert payload["error"]["details"]["role"] == "artifacts"
    assert result.stdout == ""
    assert not marker.exists()
    assert not log_parent.exists()


def test_wrapper_fails_before_packer_and_exports_effective_paths(tmp_path: Path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    marker = tmp_path / "packer-called.json"
    fake_packer = bin_dir / "packer"
    fake_packer.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib\n"
        "pathlib.Path(os.environ['PACKER_TEST_MARKER']).write_text(json.dumps({"
        "'args': __import__('sys').argv[1:], 'artifacts': os.environ['PACKER_ARTIFACTS_DIR'], "
        "'manifests': os.environ['PACKER_MANIFESTS_DIR'], "
        "'run_id': os.environ['PKR_VAR_packer_run_id'], "
        "'timestamp': os.environ['PKR_VAR_packer_build_timestamp']}))\n"
    )
    fake_packer.chmod(0o755)
    environment = isolated_env(
        PATH=f"{bin_dir}:{os.environ['PATH']}",
        PACKER_TEST_MARKER=str(marker),
        PACKER_BUILD_TIMESTAMP="20260803T120000Z",
        PACKER_RUN_ID="operator-run-01",
    )
    blocked = tmp_path / "blocked"
    blocked.write_text("not a directory")
    failed = subprocess.run(
        [
            str(RUN),
            "--artifacts",
            str(blocked / "artifacts"),
            "--",
            "build",
            "template",
        ],
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )
    assert failed.returncode != 0 and not marker.exists()

    state_root = tmp_path / "ready"
    success = subprocess.run(
        [str(RUN), *state_arguments(state_root), "--", "inspect", "template"],
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )
    assert success.returncode == 0
    invocation = json.loads(marker.read_text())
    assert invocation == {
        "args": ["inspect", "template"],
        "artifacts": str(state_root / "data/artifacts"),
        "manifests": str(state_root / "data/manifests"),
        "run_id": "operator-run-01",
        "timestamp": "20260803T120000Z",
    }


def test_same_second_concurrent_runs_resolve_distinct_manifest_names(tmp_path: Path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    manifests = tmp_path / "resolved-manifests"
    manifests.mkdir()
    fake_packer = bin_dir / "packer"
    fake_packer.write_text(
        "#!/usr/bin/env python3\n"
        "import os, pathlib\n"
        "name = f\"2026-08-03 12:00:00-{os.environ['PKR_VAR_packer_run_id']}.json\"\n"
        "(pathlib.Path(os.environ['PACKER_TEST_MANIFESTS']) / name).touch()\n"
    )
    fake_packer.chmod(0o755)
    environment = isolated_env(
        PATH=f"{bin_dir}:{os.environ['PATH']}",
        PACKER_BUILD_TIMESTAMP="20260803T120000Z",
        PACKER_TEST_MANIFESTS=str(manifests),
    )
    command = [str(RUN), *state_arguments(tmp_path / "state"), "--", "build"]
    runs = [subprocess.Popen(command, env=environment) for _ in range(2)]
    assert [run.wait() for run in runs] == [0, 0]
    names = sorted(path.name for path in manifests.iterdir())
    assert len(names) == len(set(names)) == 2

    templates = [
        template.read_text()
        for template in (ROOT / "builds").glob("**/*.pkr.hcl")
        if 'post-processor "manifest"' in template.read_text()
    ]
    assert len(templates) == 27
    assert all(
        'variable "packer_run_id"' in source
        and "${local.manifest_date}-${var.packer_run_id}.json" in source
        for source in templates
    )


@pytest.mark.parametrize(
    "run_id", ["", "../escape", "dir/name", r"dir\name", ".hidden", "line\nbreak"]
)
def test_unsafe_run_id_fails_before_spawn(run_id: str, tmp_path: Path):
    state_root = tmp_path / "state"
    result = subprocess.run(
        [str(RUN), *state_arguments(state_root), "--", "build"],
        env=isolated_env(PACKER_RUN_ID=run_id),
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2
    assert result.stderr == "PACKER_RUN_ID must be a safe 1-64 character identifier\n"
    assert not state_root.exists()


@pytest.mark.parametrize(
    "timestamp",
    ["", "2026-08-03T12:00:00Z", "20260803T120000", "20261303T120000Z", "../escape"],
)
def test_unsafe_build_timestamp_fails_before_spawn(timestamp: str, tmp_path: Path):
    state_root = tmp_path / "state"
    result = subprocess.run(
        [str(RUN), *state_arguments(state_root), "--", "build"],
        env=isolated_env(
            PACKER_BUILD_TIMESTAMP=timestamp,
            PACKER_RUN_ID="operator-run-01",
        ),
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2
    assert result.stderr == (
        "PACKER_BUILD_TIMESTAMP must be a valid UTC timestamp in "
        "YYYYMMDDTHHMMSSZ format\n"
    )
    assert not state_root.exists()


@pytest.mark.parametrize(
    ("template", "expression"),
    [
        ("builds/linux/ubuntu/24-04-lts/linux-ubuntu.pkr.hcl", "local.manifest_path"),
        ("builds/windows/server/2025/windows-server.pkr.hcl", "local.ovf_export_path"),
    ],
)
def test_representative_hcl_is_evaluated_by_packer(
    template: str, expression: str, tmp_path: Path
):
    variable = (
        "PKR_VAR_packer_manifests_dir"
        if "manifest" in expression
        else "PKR_VAR_packer_artifacts_dir"
    )
    default = (
        "/srv/iac/packer/data/manifests/"
        if "manifest" in expression
        else "/srv/iac/packer/data/artifacts/"
    )
    custom = str(tmp_path / ("manifests" if "manifest" in expression else "artifacts"))
    for environment, expected in (
        (isolated_env(), default),
        (isolated_env(**{variable: custom}), custom + "/"),
    ):
        result = subprocess.run(
            ["packer", "console", "-use-sequential-evaluation", str(ROOT / template)],
            input=expression,
            cwd=tmp_path,
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == expected
