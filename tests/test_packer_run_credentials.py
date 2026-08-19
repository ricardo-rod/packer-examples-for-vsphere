from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import json
import os
import signal
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "scripts/packer-run"
INFISICAL_RUN = ROOT / "scripts/infisical-run"


def load_runner():
    loader = importlib.machinery.SourceFileLoader("packer_run_credentials", str(RUN))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha512_crypt(password: str, salt: str = "testSalt12345678") -> str:
    result = subprocess.run(
        ["/usr/bin/openssl", "passwd", "-6", "-stdin", "-salt", salt],
        input=password,
        text=True,
        capture_output=True,
        check=True,
    )
    return result.stdout.strip()


@pytest.fixture
def credential_harness(tmp_path: Path) -> tuple[Path, dict[str, str], Path, Path]:
    checkout = tmp_path / "checkout"
    scripts = checkout / "scripts"
    scripts.mkdir(parents=True)
    wrapper = scripts / "packer-run"
    wrapper.write_bytes(RUN.read_bytes())
    wrapper.chmod(0o755)

    state_record = tmp_path / "state-record.json"
    state = scripts / "packer-state"
    state.write_text(
        "#!/usr/bin/env python3\n"
        "import json,os,pathlib\n"
        "argv=__import__('sys').argv[1:]\n"
        "plugin=next((a.split('=',1)[1] for a in argv if a.startswith('--plugins=')),None)\n"
        "if plugin is None and '--plugins' in argv: plugin=argv[argv.index('--plugins')+1]\n"
        "environment={'PACKER_STATE_CANARY':'ready'}\n"
        "plugins={'value':None,'source':'disabled','ready':True}\n"
        "if plugin is not None:\n"
        " environment['PACKER_PLUGIN_PATH']=plugin\n"
        " plugins={'value':plugin,'source':'explicit','ready':True}\n"
        "pathlib.Path(os.environ['STATE_RECORD']).write_text(json.dumps({"
        "'argv':argv,"
        "'has_password':'PKR_VAR_build_password' in os.environ,"
        "'has_hash':'PKR_VAR_build_password_encrypted' in os.environ,"
        "'plugin':os.environ.get('PACKER_PLUGIN_PATH'),"
        "'logs':sorted(k for k in os.environ if k.startswith('PACKER_LOG') "
        "or k.startswith('PACKER_DEBUG') or (k.startswith('PACKER_') and k.endswith('_DEBUG_LOG')))}))\n"
        "print(json.dumps({'ok':True,'result':{'environment':environment,'plugins':plugins}}))\n"
    )
    state.chmod(0o755)

    child_record = tmp_path / "child-record.json"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    packer = bin_dir / "packer"
    packer.write_text(
        "#!/usr/bin/env python3\n"
        "import hashlib,json,os,pathlib,signal,subprocess,sys\n"
        "password=os.environ['PKR_VAR_build_password']\n"
        "encrypted=os.environ['PKR_VAR_build_password_encrypted']\n"
        "salt=encrypted.split('$')[2]\n"
        "verified=subprocess.run(['/usr/bin/openssl','passwd','-6','-stdin','-salt',salt],"
        "input=password.encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL).stdout.decode().strip()\n"
        "pathlib.Path(os.environ['CHILD_RECORD']).write_text(json.dumps({"
        "'argv':sys.argv[1:], 'password_sha256':hashlib.sha256(password.encode()).hexdigest(),"
        "'hash':encrypted, 'matches':verified == encrypted,"
        "'state':os.environ.get('PACKER_STATE_CANARY'),"
        "'plugin':os.environ.get('PACKER_PLUGIN_PATH'),"
        "'logs':sorted(k for k in os.environ if k.startswith('PACKER_LOG') "
        "or k.startswith('PACKER_DEBUG') or (k.startswith('PACKER_') and k.endswith('_DEBUG_LOG'))),"
        "'required':sorted(k for k in os.environ if k in {"
        "'PKR_VAR_build_password','PKR_VAR_build_password_encrypted',"
        "'PKR_VAR_vsphere_username','PKR_VAR_vsphere_password',"
        "'PKR_VAR_rhsm_activation_key','PKR_VAR_rhsm_organization'}),"
        "'infisical':[key for key in os.environ if key.startswith('INFISICAL_')]}))\n"
        "mode=os.environ.get('CHILD_MODE','exit')\n"
        "if os.environ.get('CHILD_OUTPUT') == '1': "
        "print('child stdout'); print('child stderr', file=sys.stderr)\n"
        "if mode == 'signal': os.kill(os.getpid(), signal.SIGTERM)\n"
        "raise SystemExit(int(os.environ.get('CHILD_EXIT','0')))\n"
    )
    packer.chmod(0o755)
    environment = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "STATE_RECORD": str(state_record),
        "CHILD_RECORD": str(child_record),
        "PACKER_BUILD_TIMESTAMP": "20260818T120000Z",
        "PACKER_RUN_ID": "credential-test",
    }
    return wrapper, environment, state_record, child_record


def invoke(
    harness: tuple[Path, dict[str, str], Path, Path],
    state_arguments: tuple[str, ...] = (),
    **environment: str,
) -> subprocess.CompletedProcess[str]:
    wrapper, base, _state_record, _child_record = harness
    return subprocess.run(
        [str(wrapper), *state_arguments, "--", "build", "builds/linux/rhel/10"],
        cwd=wrapper.parents[1],
        env={**base, **environment},
        text=True,
        capture_output=True,
        check=False,
    )


def test_generated_credentials_are_random_matching_and_child_only(
    credential_harness: tuple[Path, dict[str, str], Path, Path],
) -> None:
    wrapper, _environment, state_record, child_record = credential_harness
    first = invoke(credential_harness)
    first_record = json.loads(child_record.read_text())
    child_record.unlink()
    second = invoke(credential_harness)
    second_record = json.loads(child_record.read_text())

    assert first.returncode == second.returncode == 0
    assert first.stdout == first.stderr == second.stdout == second.stderr == ""
    assert first_record["matches"] is second_record["matches"] is True
    assert first_record["password_sha256"] != second_record["password_sha256"]
    assert first_record["hash"] != second_record["hash"]
    assert first_record["hash"].startswith("$6$")
    assert (
        first_record["argv"]
        == second_record["argv"]
        == [
            "build",
            "builds/linux/rhel/10",
        ]
    )
    assert first_record["state"] == second_record["state"] == "ready"
    assert json.loads(state_record.read_text()) == {
        "argv": ["evaluate", "--provision"],
        "has_password": False,
        "has_hash": False,
        "logs": [],
        "plugin": None,
    }
    source_bytes = wrapper.read_bytes()
    for record in (first_record, second_record):
        assert record["hash"].encode() not in source_bytes
        assert (
            record["hash"]
            not in first.stdout + first.stderr + second.stdout + second.stderr
        )


def test_rhel_10_2_local_dry_harness_receives_all_required_credentials(
    credential_harness: tuple[Path, dict[str, str], Path, Path], tmp_path: Path
) -> None:
    wrapper, environment, _state_record, child_record = credential_harness
    home = tmp_path / "home"
    secret_dir = home / ".config/packer"
    secret_dir.mkdir(parents=True, mode=0o700)
    plugins = secret_dir / "plugins"
    plugins.mkdir(mode=0o755)
    (home / ".config").chmod(0o700)
    for name, content in {
        "vsphere.env": (
            "PKR_VAR_vsphere_username=dry-user\nPKR_VAR_vsphere_password=dry-password\n"
        ),
        "rhel.env": (
            "PKR_VAR_rhsm_activation_key=dry-activation\n"
            "PKR_VAR_rhsm_organization=dry-organization\n"
        ),
    }.items():
        path = secret_dir / name
        path.write_text(content)
        path.chmod(0o600)
    runtime = {
        key: value
        for key, value in environment.items()
        if not key.startswith("INFISICAL_")
    }
    runtime["HOME"] = str(home)
    runtime.update(
        PACKER_LOG="TRACE",
        PACKER_LOG_PATH=str(tmp_path / "must-not-exist/packer.log"),
        PACKER_LOG_TIMESTAMP="1",
        PACKER_LOG_SECRET_FILTER="0",
        PACKER_DEBUG="1",
        PACKER_AZURE_DEBUG_LOG="1",
    )

    result = subprocess.run(
        [
            str(INFISICAL_RUN),
            "--metadata",
            "/not-used.json",
            "--env",
            "dev",
            "--path",
            "/packer/vsphere",
            "--path",
            "/packer/rhel",
            "--",
            str(wrapper),
            "--configuration",
            str(secret_dir),
            "--plugins",
            str(plugins),
            "--no-logs",
            "--",
            "build",
            "builds/linux/rhel/10",
        ],
        cwd=wrapper.parents[1],
        env=runtime,
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout == result.stderr == ""
    record = json.loads(child_record.read_text())
    assert record["matches"] is True
    assert record["infisical"] == []
    assert record["logs"] == []
    assert record["plugin"] == str(plugins)
    assert not (tmp_path / "must-not-exist").exists()
    assert record["required"] == sorted(
        [
            "PKR_VAR_build_password",
            "PKR_VAR_build_password_encrypted",
            "PKR_VAR_rhsm_activation_key",
            "PKR_VAR_rhsm_organization",
            "PKR_VAR_vsphere_password",
            "PKR_VAR_vsphere_username",
        ]
    )


@pytest.mark.parametrize(
    "environment",
    [
        {"PKR_VAR_build_password": "one-half"},
        {"PKR_VAR_build_password_encrypted": "$6$salt$invalid"},
        {
            "PKR_VAR_build_password": "mismatch",
            "PKR_VAR_build_password_encrypted": sha512_crypt("different"),
        },
    ],
)
def test_incomplete_or_mismatched_supplied_credentials_fail_before_packer(
    credential_harness: tuple[Path, dict[str, str], Path, Path],
    environment: dict[str, str],
) -> None:
    _wrapper, _base, _state_record, child_record = credential_harness
    result = invoke(credential_harness, **environment)

    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == "build password credentials are invalid or unavailable\n"
    assert not child_record.exists()
    assert all(value not in result.stderr for value in environment.values())


def test_no_logs_scrubs_state_and_packer_child_environments(
    credential_harness: tuple[Path, dict[str, str], Path, Path],
) -> None:
    _wrapper, _base, state_record, child_record = credential_harness
    result = invoke(
        credential_harness,
        state_arguments=("--no-logs",),
        PACKER_LOG="TRACE",
        PACKER_LOG_PATH="/secret/log/path",
        PACKER_LOG_TIMESTAMP="1",
        PACKER_LOG_SECRET_FILTER="0",
        PACKER_DEBUG="1",
        PACKER_DEBUG_COLOR="1",
        PACKER_AZURE_DEBUG_LOG="1",
        CHILD_OUTPUT="1",
    )

    assert result.returncode == 0
    assert result.stdout == "child stdout\n"
    assert result.stderr == "child stderr\n"
    assert json.loads(state_record.read_text())["logs"] == []
    assert json.loads(child_record.read_text())["logs"] == []
    assert "/secret/log/path" not in result.stdout + result.stderr


def test_ambient_plugin_path_is_removed_without_explicit_option(
    credential_harness: tuple[Path, dict[str, str], Path, Path],
) -> None:
    _wrapper, _base, state_record, child_record = credential_harness

    result = invoke(
        credential_harness,
        PACKER_PLUGIN_PATH="/ambient/untrusted/plugins",
    )

    assert result.returncode == 0
    assert json.loads(state_record.read_text())["plugin"] is None
    assert json.loads(child_record.read_text())["plugin"] is None
    assert "/ambient/untrusted/plugins" not in result.stdout + result.stderr


def test_explicit_plugins_reach_child_and_combine_with_no_logs(
    credential_harness: tuple[Path, dict[str, str], Path, Path], tmp_path: Path
) -> None:
    _wrapper, _base, state_record, child_record = credential_harness
    plugins = tmp_path / "home/ricardo/.config/packer/plugins"
    plugins.mkdir(parents=True)

    result = invoke(
        credential_harness,
        state_arguments=(f"--plugins={plugins}", "--no-logs"),
        PACKER_PLUGIN_PATH="/ambient/untrusted/plugins",
        PACKER_LOG="TRACE",
    )

    assert result.returncode == 0
    state = json.loads(state_record.read_text())
    child = json.loads(child_record.read_text())
    assert state["plugin"] is None
    assert state["logs"] == []
    assert child["plugin"] == str(plugins)
    assert child["logs"] == []


def test_valid_supplied_pair_is_preserved_and_exit_status_is_exact(
    credential_harness: tuple[Path, dict[str, str], Path, Path],
) -> None:
    _wrapper, _base, _state_record, child_record = credential_harness
    password = "supplied compatible password"
    encrypted = sha512_crypt(password)
    result = invoke(
        credential_harness,
        state_arguments=("--plugins", "/trusted/plugins", "--no-logs"),
        PKR_VAR_build_password=password,
        PKR_VAR_build_password_encrypted=encrypted,
        CHILD_EXIT="23",
    )

    assert result.returncode == 23
    record = json.loads(child_record.read_text())
    assert record["matches"] is True
    assert record["password_sha256"] == hashlib.sha256(password.encode()).hexdigest()
    assert record["hash"] == encrypted
    assert record["plugin"] == "/trusted/plugins"
    assert password not in result.stdout + result.stderr
    assert encrypted not in result.stdout + result.stderr


def test_openssl_failure_is_generic(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = load_runner()
    monkeypatch.setattr(runner, "OPENSSL", "/missing/openssl")

    with pytest.raises(runner.CredentialError):
        runner.build_credentials({})


def test_external_signal_preserves_process_signal(
    credential_harness: tuple[Path, dict[str, str], Path, Path],
) -> None:
    wrapper, environment, _state_record, child_record = credential_harness
    process = subprocess.Popen(
        [
            str(wrapper),
            "--plugins",
            "/trusted/plugins",
            "--no-logs",
            "--",
            "build",
            "builds/linux/rhel/10",
        ],
        cwd=wrapper.parents[1],
        env={**environment, "CHILD_MODE": "signal"},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stdout, stderr = process.communicate(timeout=10)

    assert process.returncode == -signal.SIGTERM
    assert stdout == stderr == ""
    assert child_record.exists()
