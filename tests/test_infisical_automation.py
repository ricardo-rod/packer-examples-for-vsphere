from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pty
import secrets
import select
import signal
import stat
import subprocess
import sys
import termios
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / "scripts/infisical-bootstrap"
CONFIGURE = ROOT / "scripts/infisical-configure"
RUN = ROOT / "scripts/infisical-run"
STATUS = ROOT / "scripts/infisical-status"
WRITE = ROOT / "scripts/infisical-write"
IMPLEMENTATION = ROOT / "scripts/lib/infisical_automation.py"

spec = importlib.util.spec_from_file_location("infisical_automation", IMPLEMENTATION)
assert spec is not None and spec.loader is not None
automation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(automation)

FAKE_CURL = r"""#!/usr/bin/env python3
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

state_path = Path(os.environ["FAKE_PROVIDER_STATE"])
state = json.loads(state_path.read_text())
if "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID" in os.environ or "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET" in os.environ:
    raise SystemExit(11)
arguments = sys.argv[1:]
with Path(os.environ["FAKE_ARGV_LOG"]).open("a") as stream:
    stream.write(json.dumps(arguments) + "\n")
configuration = sys.stdin.read()
match = re.search(r"Authorization: Bearer ([^\"\n]+)", configuration)
if match is None or hashlib.sha256(match.group(1).encode()).hexdigest() != os.environ["FAKE_TOKEN_HASH"]:
    response, status = {"error": "unauthorized"}, 401
else:
    method = arguments[arguments.index("--request") + 1]
    parsed = urlsplit(arguments[-1])
    state.setdefault("domains", []).append(f"{parsed.scheme}://{parsed.netloc}")
    state.setdefault("requests", []).append([method, parsed.path])
    state.setdefault("urls", []).append(parsed.path + (f"?{parsed.query}" if parsed.query else ""))
    body = {}
    if "--data-binary" in arguments:
        source = arguments[arguments.index("--data-binary") + 1]
        descriptor = int(source.rsplit("/", 1)[1])
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            body = json.loads(stream.read())
    if state.get("malformed_projects") and parsed.path == "/api/v1/projects":
        response, status = {"projects": "invalid"}, 200
    elif parsed.path == "/api/v1/projects" and method == "GET":
        response, status = {"projects": state["projects"]}, 200
    elif parsed.path == "/api/v1/projects" and method == "POST":
        if "slug" in body:
            response, status = {"error": "client slug forbidden"}, 400
        else:
            project = {
                "id": "project-id-1",
                "slug": f"{body['projectName']}-server-slug",
                "name": body["projectName"],
                "orgId": state["organization_id"],
                "environments": [],
            }
            state["projects"].append(project)
            response, status = {"project": project}, 200
    elif parsed.path == "/api/v1/projects/project-id-1" and method == "GET":
        state["project_detail_reads"] = state.get("project_detail_reads", 0) + 1
        final_failure = (
            state.get("final_verification_failure")
            if state["project_detail_reads"] >= 2
            else None
        )
        if state.get("project_detail_failure") or final_failure == "provider":
            response, status = {"error": "unavailable"}, 503
        elif state.get("malformed_project_detail") or final_failure == "schema":
            response, status = {"project": []}, 200
        elif final_failure == "drift":
            response, status = {
                "project": {**state["projects"][0], "orgId": "wrong-organization"}
            }, 200
        else:
            response, status = {"project": state["projects"][0]}, 200
    elif parsed.path.endswith("/environments") and method == "POST":
        environment = {"id": f"environment-{body['slug']}", **body}
        state["projects"][0]["environments"].append(environment)
        response, status = {"environment": environment}, 200
    elif parsed.path == "/api/v2/folders" and method == "GET":
        query = parse_qs(parsed.query)
        key = f"{query['environment'][0]}|{query['path'][0]}"
        response = {"folders": [{"name": name} for name in state["folders"].get(key, [])]}
        status = 200
    elif parsed.path == "/api/v2/folders" and method == "POST":
        key = f"{body['environment']}|{body['path']}"
        state["folders"].setdefault(key, []).append(body["name"])
        response, status = {"folder": {"name": body["name"], "path": body["path"]}}, 200
    elif parsed.path.startswith("/api/v4/secrets/") and method == "GET":
        query = parse_qs(parsed.query)
        key = f"{query['environment'][0]}|{query['secretPath'][0]}|{parsed.path.rsplit('/', 1)[1]}"
        if state.get("malformed_secret_lookup"):
            response, status = {"secret": []}, 200
        elif key in state["secrets"]:
            secret = {"id": "secret-id"}
            if query.get("viewSecretValue") == ["true"]:
                metadata = state.setdefault("secret_metadata", {}).get(key, {})
                secret["secretValue"] = (
                    "PACKER_INVALID_PLACEHOLDER_V1_PROVIDER_REDACTED"
                    if metadata.get("placeholder")
                    else "configured-provider-value"
                )
                secret["secretComment"] = metadata.get("comment", "")
            response, status = {"secret": secret}, 200
        else:
            response, status = {"error": "not found"}, 404
    elif parsed.path.startswith("/api/v4/secrets/") and method in {"POST", "PATCH"}:
        key = f"{body['environment']}|{body['secretPath']}|{parsed.path.rsplit('/', 1)[1]}"
        if os.environ.get("FAKE_SECRET_WRITE_BARRIER"):
            Path(os.environ["FAKE_SECRET_WRITE_BARRIER"]).touch()
            time.sleep(float(os.environ.get("FAKE_SECRET_WRITE_DELAY", "0")))
        state["secret_write_count"] = state.get("secret_write_count", 0) + 1
        if state.get("fail_secret_write_at") == state["secret_write_count"]:
            response, status = {"error": "unavailable"}, 503
        elif state.get("approval") or state.get("approval_at") == state["secret_write_count"]:
            response = {"approval": {"id": state.get("approval_id", "approval-id")}}
            status = 200
        else:
            previous_metadata = state.setdefault("secret_metadata", {}).get(key, {})
            state["secrets"][key] = hashlib.sha256(body["secretValue"].encode()).hexdigest()
            state.setdefault("secret_metadata", {})[key] = {
                "placeholder": body["secretValue"].startswith("PACKER_INVALID_PLACEHOLDER_V1_"),
                "comment": body.get(
                    "secretComment", previous_metadata.get("comment", "")
                ),
            }
            response = {"secret": {"id": "secret-id"}}
            status = 200
    else:
        response, status = {"error": "unknown route"}, 404
state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
if state.get("curl_timeout"):
    sys.stdout.write(state["provider_canary"])
    raise SystemExit(28)
if state.get("malformed_json"):
    sys.stdout.write('{"provider":"' + state["provider_canary"] + '"\n200')
elif state.get("deep_json"):
    sys.stdout.write("[" * 2000 + json.dumps(state["provider_canary"]) + "]" * 2000 + "\n200")
else:
    sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n" + str(status))
"""

FAKE_INFISICAL = r"""#!/usr/bin/env python3
import hashlib
import json
import os
import sys
from pathlib import Path

with Path(os.environ["FAKE_ARGV_LOG"]).open("a") as stream:
    stream.write(json.dumps(sys.argv[1:]) + "\n")
domain = sys.argv[sys.argv.index("--domain") + 1]
if domain != os.environ["INFISICAL_TEST_EXPECTED_DOMAIN"]:
    raise SystemExit(8)
if "INFISICAL_API_URL" in os.environ or "INFISICAL_DOMAIN" in os.environ:
    raise SystemExit(8)
if sys.argv[1] == "login":
    if not os.environ.get("INFISICAL_UNIVERSAL_AUTH_CLIENT_ID") or not os.environ.get("INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET"):
        raise SystemExit(9)
    expected_secret_hash = os.environ.get("INFISICAL_TEST_EXPECTED_CLIENT_SECRET_HASH")
    if expected_secret_hash and hashlib.sha256(os.environ["INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET"].encode()).hexdigest() != expected_secret_hash:
        raise SystemExit(9)
    print(os.environ["INFISICAL_TEST_ACCESS_TOKEN"])
    raise SystemExit(0)
if sys.argv[1] != "export" or os.environ.get("INFISICAL_TOKEN") != os.environ["INFISICAL_TEST_ACCESS_TOKEN"]:
    raise SystemExit(10)
path = next(value.split("=", 1)[1] for value in sys.argv if value.startswith("--path="))
if path == "/packer/vsphere":
    payload = [{"key": "PKR_VAR_vsphere_username", "value": os.environ["INFISICAL_TEST_FETCHED_SECRET"]}]
elif path == "/packer/hcp":
    payload = [{"key": "HCP_PROJECT_ID", "value": "hcp-project"}]
elif path == "/packer/rhel":
    payload = [{"key": "PKR_VAR_rhsm_organization", "value": os.environ["INFISICAL_TEST_FETCHED_SECRET"]}]
else:
    payload = []
print(json.dumps(payload, separators=(",", ":")))
"""

TARGET = r"""#!/usr/bin/env python3
import json
import os
from pathlib import Path

required = [name for name in ("PKR_VAR_vsphere_username", "PKR_VAR_rhsm_organization", "HCP_PROJECT_ID") if name in os.environ]
forbidden = sorted(name for name in os.environ if name.startswith("INFISICAL_"))
Path(os.environ["TARGET_RECORD"]).write_text(json.dumps({"required": required, "forbidden": forbidden}))
raise SystemExit(int(os.environ.get("TARGET_EXIT", "17")))
"""


class SecretCanary(str):
    def __repr__(self) -> str:
        return "<redacted canary>"


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def assert_absent(value: str, *streams: str) -> None:
    if any(value in stream for stream in streams):
        raise AssertionError("sensitive test data appeared in observable output")


def assert_absent_from_files(value: str, *roots: Path) -> None:
    encoded = value.encode()
    for root in roots:
        for path in root.rglob("*"):
            if (
                path.is_file()
                and ".git" not in path.parts
                and encoded in path.read_bytes()
            ):
                raise AssertionError("sensitive test data appeared in a retained file")


@pytest.fixture
def fake_provider(tmp_path: Path) -> tuple[dict[str, str], Path, Path]:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    curl = fake_bin / "curl"
    curl.write_text(FAKE_CURL)
    curl.chmod(0o700)
    infisical = fake_bin / "infisical"
    infisical.write_text(FAKE_INFISICAL)
    infisical.chmod(0o700)
    target = tmp_path / "target"
    target.write_text(TARGET)
    target.chmod(0o700)
    state_path = tmp_path / "provider-state.json"
    state_path.write_text(
        json.dumps(
            {
                "organization_id": "organization-from-identity",
                "projects": [],
                "folders": {},
                "secrets": {},
                "requests": [],
            }
        )
    )
    argv_log = tmp_path / "provider-argv.jsonl"
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("INFISICAL_")
    }
    environment.update(
        PATH=f"{fake_bin}:{environment['PATH']}",
        XDG_STATE_HOME=str(tmp_path / "state"),
        FAKE_PROVIDER_STATE=str(state_path),
        FAKE_ARGV_LOG=str(argv_log),
    )
    return environment, state_path, target


def invoke(
    script: Path,
    *arguments: str,
    env: dict[str, str],
    input_value: str | None = None,
    xtrace: bool = False,
) -> subprocess.CompletedProcess[str]:
    command = ["bash", "-x", str(script)] if xtrace else [str(script)]
    return subprocess.run(
        [*command, *arguments],
        cwd=ROOT,
        env=env,
        input=input_value,
        text=True,
        capture_output=True,
        check=False,
        timeout=20,
    )


def wait_for_path(path: Path, timeout: float = 5) -> None:
    deadline = time.monotonic() + timeout
    while not path.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert path.exists()


def invoke_pty(
    script: Path,
    *arguments: str,
    env: dict[str, str],
    interactions: list[tuple[bytes, bytes | None]],
    xtrace: bool = False,
    stdin_value: bytes | None = None,
    typeahead: bytes | None = None,
) -> tuple[int, str, bool]:
    command = ["bash", "-x", str(script)] if xtrace else [str(script)]
    stdin_read = stdin_write = -1
    if stdin_value is not None:
        stdin_read, stdin_write = os.pipe()
    pid, descriptor = pty.fork()
    if pid == 0:
        if stdin_read >= 0:
            os.close(stdin_write)
            os.dup2(stdin_read, 0)
            os.close(stdin_read)
        os.chdir(ROOT)
        os.execvpe(command[0], [*command, *arguments], env)
    if stdin_read >= 0:
        os.close(stdin_read)
        os.write(stdin_write, stdin_value)
        os.close(stdin_write)
    output = bytearray()
    deadline = time.monotonic() + 20
    reaped = False
    try:
        if typeahead is not None:
            while time.monotonic() < deadline:
                if not termios.tcgetattr(descriptor)[3] & termios.ECHO:
                    os.write(descriptor, typeahead)
                    break
                time.sleep(0.001)
            else:
                raise AssertionError("terminal echo was not disabled")

        for expected, response in interactions:
            while expected not in output and time.monotonic() < deadline:
                readable, _, _ = select.select(
                    [descriptor], [], [], max(0, deadline - time.monotonic())
                )
                if not readable:
                    break
                try:
                    output.extend(os.read(descriptor, 4096))
                except OSError:
                    break
            if expected not in output:
                raise AssertionError("expected PTY prompt was not observed")
            if response is None:
                os.kill(pid, signal.SIGINT)
            elif response:
                os.write(descriptor, response)

        while time.monotonic() < deadline:
            child, status = os.waitpid(pid, os.WNOHANG)
            readable, _, _ = select.select([descriptor], [], [], 0.05)
            if readable:
                try:
                    output.extend(os.read(descriptor, 4096))
                except OSError:
                    pass
            if child == pid:
                reaped = True
                echo_restored = bool(termios.tcgetattr(descriptor)[3] & termios.ECHO)
                return (
                    os.waitstatus_to_exitcode(status),
                    output.decode(errors="replace"),
                    echo_restored,
                )
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        reaped = True
        raise AssertionError("PTY command timed out")
    finally:
        if not reaped:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
        os.close(descriptor)


def metadata_path(tmp_path: Path) -> Path:
    return tmp_path / "external/metadata.json"


def write_metadata(
    path: Path,
    domain: str = "https://app.infisical.com",
    configurator_client_id: str | None = None,
    pending_operations: list[dict[str, str]] | None = None,
) -> None:
    path.parent.mkdir(mode=0o700, exist_ok=True)
    payload = {
        "schema_version": 1,
        "organization_id": "organization-from-identity",
        "project_id": "project-id-1",
        "project_slug": "iac-p0-server-slug",
        "project_name": "iac-p0",
        "domain": domain,
        "environments": list(automation.ENVIRONMENTS),
        "paths": list(automation.PATHS),
    }
    if configurator_client_id is not None:
        payload["configuratorClientId"] = configurator_client_id
    if pending_operations is not None:
        payload["pendingOperations"] = pending_operations
    path.write_text(
        json.dumps(
            payload,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    )
    path.chmod(0o600)


def seed_status_state(state_path: Path) -> None:
    state = json.loads(state_path.read_text())
    state["projects"] = [
        {
            "id": "project-id-1",
            "slug": "iac-p0-server-slug",
            "name": "iac-p0",
            "orgId": "organization-from-identity",
            "environments": [
                {"id": f"environment-{item['slug']}", **item}
                for item in automation.ENVIRONMENTS
            ],
        }
    ]
    state["folders"] = {
        f"{environment['slug']}|/": ["packer"]
        for environment in automation.ENVIRONMENTS
    }
    state["folders"].update(
        {
            f"{environment['slug']}|/packer": [
                Path(path).name for path in automation.PATHS
            ]
            for environment in automation.ENVIRONMENTS
        }
    )
    state["requests"] = []
    state["urls"] = []
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))


def status_arguments(metadata: Path, environment: str | None = None) -> list[str]:
    arguments = ["--metadata", str(metadata)]
    if environment is not None:
        arguments.extend(["--env", environment])
    return arguments


def configure_arguments(
    metadata: Path,
    *,
    environments: tuple[str, ...] = (),
    groups: tuple[str, ...] = (),
    mode: str | None = None,
    replace_existing: bool = False,
    path: str | None = None,
    key: str | None = None,
) -> list[str]:
    arguments = ["--metadata", str(metadata)]
    for environment in environments:
        arguments.extend(["--env", environment])
    for group in groups:
        arguments.extend(["--group", group])
    if mode is not None:
        arguments.append(f"--{mode}")
    if replace_existing:
        arguments.append("--replace-existing")
    if path is not None:
        arguments.extend(["--path", path])
    if key is not None:
        arguments.extend(["--key", key])
    return arguments


def configurator_environment(environment: dict[str, str], token: str) -> dict[str, str]:
    return {**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)}


def seed_remote_secret(
    state_path: Path,
    environment: str,
    key: str,
    state_name: str,
) -> str:
    path = automation.KEY_PATHS[key]
    identity = f"{environment}|{path}|{key}"
    state = json.loads(state_path.read_text())
    state["secrets"][identity] = digest(f"seeded-{state_name}-{identity}")
    state.setdefault("secret_metadata", {})[identity] = {
        "placeholder": state_name == "placeholder",
        "comment": (
            automation.PLACEHOLDER_COMMENT if state_name == "placeholder" else ""
        ),
    }
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    return identity


def pending_entry(
    environment: str,
    key: str,
    operation: str = "create",
    approval_id: str = "approval-id",
) -> dict[str, str]:
    return {
        "environment": environment,
        "path": automation.KEY_PATHS[key],
        "key": key,
        "operation": operation,
        "approvalId": approval_id,
    }


def assert_status_read_only(state_path: Path) -> None:
    state = json.loads(state_path.read_text())
    requests = state["requests"]
    assert requests
    assert {method for method, _path in requests} == {"GET"}
    for url in state["urls"]:
        parsed = urlsplit(url)
        assert "/secrets" not in parsed.path
        if parsed.path == "/api/v1/projects/project-id-1":
            assert parsed.query == ""
            continue
        assert parsed.path == "/api/v2/folders"
        query = parse_qs(parsed.query, strict_parsing=True)
        assert query == {
            "projectId": ["project-id-1"],
            "environment": [query["environment"][0]],
            "path": [query["path"][0]],
        }
        assert query["environment"][0] in {"dev", "staging", "prod"}
        assert query["path"][0] in {"/", "/packer"}


def expected_health_urls() -> list[str]:
    urls = ["/api/v1/projects/project-id-1"]
    for environment in automation.ENVIRONMENTS:
        for path in ("/", "/packer"):
            query = urlencode(
                {
                    "projectId": "project-id-1",
                    "environment": environment["slug"],
                    "path": path,
                }
            )
            urls.append(f"/api/v2/folders?{query}")
    return urls


def assert_final_healthy_verification(state: dict[str, object]) -> None:
    expected_urls = expected_health_urls()
    requests = state["requests"]
    urls = state["urls"]
    assert urls[-len(expected_urls) :] == expected_urls
    assert requests[-len(expected_urls) :] == [
        ["GET", urlsplit(url).path] for url in expected_urls
    ]
    assert not any("/secrets" in url for url in urls)


def assert_curl_timeouts(argv_log: Path) -> None:
    invocations = [json.loads(line) for line in argv_log.read_text().splitlines()]
    assert invocations
    for arguments in invocations:
        connect_index = arguments.index("--connect-timeout")
        total_index = arguments.index("--max-time")
        assert arguments[connect_index + 1] == str(
            automation.CURL_CONNECT_TIMEOUT_SECONDS
        )
        assert arguments[total_index + 1] == str(automation.CURL_TOTAL_TIMEOUT_SECONDS)


def bootstrap(
    environment: dict[str, str], metadata: Path, token: str, *extra: str
) -> subprocess.CompletedProcess[str]:
    env = {**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)}
    return invoke(
        BOOTSTRAP,
        "--project",
        "iac-p0",
        "--metadata",
        str(metadata),
        *extra,
        env=env,
    )


def test_status_reports_healthy_project_and_folder_tree_without_mutation(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    seed_status_state(state_path)
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        STATUS,
        *status_arguments(metadata),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
    )

    expected = [
        "project name=iac-p0 slug=iac-p0-server-slug status=present",
    ]
    for selected in automation.ENVIRONMENTS:
        expected.append(
            f"environment slug={selected['slug']} name={selected['name']} "
            "status=present"
        )
        expected.extend(
            f"path env={selected['slug']} value={path} status=present"
            for path in automation.PATHS
        )
    expected.append("result healthy")
    assert result.returncode == 0, result.stderr
    assert result.stdout == "\n".join(expected) + "\n"
    assert result.stderr == ""
    assert_status_read_only(state_path)
    assert_curl_timeouts(Path(environment["FAKE_ARGV_LOG"]))
    assert_absent(token, result.stdout, result.stderr)


def test_status_environment_filter_reads_and_reports_only_selected_environment(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    seed_status_state(state_path)
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        STATUS,
        *status_arguments(metadata, "staging"),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
    )

    assert result.returncode == 0, result.stderr
    assert "environment slug=staging name=Staging status=present" in result.stdout
    assert "env=staging" in result.stdout
    assert "env=dev" not in result.stdout
    assert "env=prod" not in result.stdout
    assert len(json.loads(state_path.read_text())["requests"]) == 3
    assert_status_read_only(state_path)


@pytest.mark.parametrize("drift", ["folder", "environment", "project"])
def test_status_returns_drift_without_mutation(
    fake_provider: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    drift: str,
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    seed_status_state(state_path)
    state = json.loads(state_path.read_text())
    if drift == "folder":
        state["folders"]["dev|/packer"].remove("vsphere")
    elif drift == "environment":
        state["projects"][0]["environments"][0]["name"] = "Wrong"
    else:
        state["projects"][0]["orgId"] = "wrong-organization"
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        STATUS,
        *status_arguments(metadata, "dev"),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
    )

    assert result.returncode == 3
    assert result.stdout.endswith("result drift\n")
    assert result.stderr == ""
    assert "project-id-1" not in result.stdout
    assert "organization" not in result.stdout
    if drift == "folder":
        assert "path env=dev value=/packer/vsphere status=missing" in result.stdout
    elif drift == "environment":
        assert "environment slug=dev name=Development status=missing" in result.stdout
    else:
        assert (
            "project name=iac-p0 slug=iac-p0-server-slug status=drift" in result.stdout
        )
    assert_status_read_only(state_path)


def test_status_returns_schema_failure_for_malformed_provider_response(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    seed_status_state(state_path)
    state = json.loads(state_path.read_text())
    state["malformed_project_detail"] = True
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        STATUS,
        *status_arguments(metadata),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
    )

    assert result.returncode == 6
    assert result.stdout == ""
    assert (
        result.stderr
        == "infisical automation failed: status provider response schema is invalid\n"
    )
    assert_status_read_only(state_path)


def test_status_uses_distinct_authentication_and_provider_failure_codes(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata, configurator_client_id="configurator-client-id")
    seed_status_state(state_path)

    auth_failure = invoke(STATUS, *status_arguments(metadata), env=environment)

    assert auth_failure.returncode == 4
    assert json.loads(state_path.read_text())["requests"] == []

    state = json.loads(state_path.read_text())
    state["project_detail_failure"] = True
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))
    provider_failure = invoke(
        STATUS,
        *status_arguments(metadata),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
    )

    assert provider_failure.returncode == 5
    assert provider_failure.stdout == ""
    assert_status_read_only(state_path)


@pytest.mark.parametrize(
    ("failure", "expected_status", "expected_message"),
    [
        ("curl_timeout", 5, "status provider read failed"),
        ("malformed_json", 6, "status provider response schema is invalid"),
        ("deep_json", 6, "status provider response schema is invalid"),
    ],
)
def test_status_bounds_and_classifies_hostile_provider_responses(
    fake_provider: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    failure: str,
    expected_status: int,
    expected_message: str,
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    seed_status_state(state_path)
    provider_canary = SecretCanary(secrets.token_urlsafe(44))
    state = json.loads(state_path.read_text())
    state[failure] = True
    state["provider_canary"] = provider_canary
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        STATUS,
        *status_arguments(metadata),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
    )

    assert result.returncode == expected_status
    assert result.stdout == ""
    assert result.stderr == f"infisical automation failed: {expected_message}\n"
    assert "Traceback" not in result.stderr
    assert_absent(provider_canary, result.stdout, result.stderr)
    assert_absent(token, result.stdout, result.stderr)
    assert_status_read_only(state_path)
    assert_curl_timeouts(Path(environment["FAKE_ARGV_LOG"]))


def test_status_maps_missing_curl_to_provider_failure_without_exec_traceback(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    seed_status_state(state_path)
    missing_bin = tmp_path / "missing-bin"
    missing_bin.mkdir()
    token = SecretCanary(secrets.token_urlsafe(44))

    result = subprocess.run(
        [sys.executable, str(IMPLEMENTATION), "status", *status_arguments(metadata)],
        cwd=ROOT,
        env={
            **environment,
            "PATH": str(missing_bin),
            "INFISICAL_TOKEN": token,
            "FAKE_TOKEN_HASH": digest(token),
        },
        text=True,
        capture_output=True,
        check=False,
        timeout=20,
    )

    assert result.returncode == 5
    assert result.stdout == ""
    assert result.stderr == "infisical automation failed: status provider read failed\n"
    assert "Traceback" not in result.stderr
    assert_absent(token, result.stdout, result.stderr)
    assert json.loads(state_path.read_text())["requests"] == []


def test_bootstrap_fails_safely_on_malformed_provider_json(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    provider_canary = SecretCanary(secrets.token_urlsafe(44))
    state = json.loads(state_path.read_text())
    state["malformed_json"] = True
    state["provider_canary"] = provider_canary
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))

    result = bootstrap(environment, metadata, token)

    assert result.returncode == 1
    assert result.stdout == ""
    assert (
        result.stderr
        == "infisical automation failed: provider response schema is invalid\n"
    )
    assert "Traceback" not in result.stderr
    assert_absent(provider_canary, result.stdout, result.stderr)
    assert_absent(token, result.stdout, result.stderr)
    assert_curl_timeouts(Path(environment["FAKE_ARGV_LOG"]))


def test_status_hidden_configurator_secret_is_xtrace_safe(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata, configurator_client_id="configurator-client-id")
    seed_status_state(state_path)
    client_secret = SecretCanary(secrets.token_urlsafe(44))
    access_token = SecretCanary(secrets.token_urlsafe(44))
    env = {
        **environment,
        "INFISICAL_TEST_ACCESS_TOKEN": access_token,
        "INFISICAL_TEST_EXPECTED_DOMAIN": "https://app.infisical.com",
        "INFISICAL_TEST_EXPECTED_CLIENT_SECRET_HASH": digest(client_secret),
        "FAKE_TOKEN_HASH": digest(access_token),
    }

    status, output, echo_restored = invoke_pty(
        STATUS,
        *status_arguments(metadata, "dev"),
        env=env,
        interactions=[(b"Configurator Client Secret: ", b"")],
        typeahead=f"{client_secret}\n".encode(),
        xtrace=True,
    )

    assert status == 0
    assert echo_restored
    assert "result healthy" in output
    assert_status_read_only(state_path)
    for value in (client_secret, access_token):
        assert_absent(value, output, metadata.read_text())
        assert_absent_from_files(value, tmp_path, ROOT)


def test_configure_authenticates_once_for_entire_batch(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata, configurator_client_id="configurator-client-id")
    client_secret = SecretCanary(secrets.token_urlsafe(44))
    access_token = SecretCanary(secrets.token_urlsafe(44))
    env = {
        **environment,
        "INFISICAL_TEST_ACCESS_TOKEN": access_token,
        "INFISICAL_TEST_EXPECTED_DOMAIN": "https://app.infisical.com",
        "INFISICAL_TEST_EXPECTED_CLIENT_SECRET_HASH": digest(client_secret),
        "FAKE_TOKEN_HASH": digest(access_token),
    }

    status, output, echo_restored = invoke_pty(
        CONFIGURE,
        *configure_arguments(
            metadata, environments=("dev",), groups=("rhel",), mode="dummy"
        ),
        env=env,
        interactions=[(b"Configurator Client Secret: ", f"{client_secret}\n".encode())],
        xtrace=True,
    )

    assert status == 0
    assert echo_restored
    assert output.count("Configurator Client Secret: ") == 1
    argv = [
        json.loads(line)
        for line in Path(environment["FAKE_ARGV_LOG"]).read_text().splitlines()
    ]
    assert sum(arguments[:1] == ["login"] for arguments in argv) == 1
    assert len(json.loads(state_path.read_text())["secrets"]) == 2
    for canary in (client_secret, access_token):
        assert_absent(canary, output, metadata.read_text())
        assert_absent_from_files(canary, tmp_path, ROOT)


def test_dummy_value_shape_is_special_only_for_vsphere_username(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        automation.secure_random, "token_urlsafe", lambda _length: "unique-suffix"
    )

    username = automation.dummy_secret_value("PKR_VAR_vsphere_username")
    assert username == (
        f"{automation.PLACEHOLDER_PREFIX}administrator@vsphere.local_unique-suffix"
    )
    assert username != "administrator@vsphere.local"
    assert automation.placeholder_secret(username, "")

    expected_default = f"{automation.PLACEHOLDER_PREFIX}unique-suffix"
    assert automation.dummy_secret_value("PKR_VAR_vsphere_password") == expected_default
    for key in automation.KEY_PATHS:
        if key != "PKR_VAR_vsphere_username":
            assert automation.dummy_secret_value(key) == expected_default
    assert "PKR_VAR_vsphere_insecure_connection" not in automation.KEY_PATHS


def test_vsphere_username_and_password_dummy_values_remain_random_and_blocked() -> None:
    usernames = {
        automation.dummy_secret_value("PKR_VAR_vsphere_username") for _ in range(2)
    }
    passwords = {
        automation.dummy_secret_value("PKR_VAR_vsphere_password") for _ in range(2)
    }

    assert len(usernames) == len(passwords) == 2
    assert all(
        value.startswith(automation.PLACEHOLDER_PREFIX)
        and "administrator@vsphere.local" in value
        and automation.placeholder_secret(value, "")
        for value in usernames
    )
    assert all(
        value.startswith(automation.PLACEHOLDER_PREFIX)
        and "administrator@vsphere.local" not in value
        and automation.placeholder_secret(value, "")
        for value in passwords
    )


def test_configure_dummy_defaults_to_all_environments_and_static_keys(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        CONFIGURE,
        *configure_arguments(metadata, mode="dummy"),
        env=configurator_environment(environment, token),
        xtrace=True,
    )

    expected_count = len(automation.ENVIRONMENTS) * len(automation.KEY_PATHS)
    assert result.returncode == 0, result.stderr
    assert result.stdout.count("state=placeholder") == expected_count
    state = json.loads(state_path.read_text())
    assert len(state["secrets"]) == expected_count
    assert len(set(state["secrets"].values())) == expected_count
    assert {identity.split("|", 1)[0] for identity in state["secrets"]} == {
        "dev",
        "staging",
        "prod",
    }
    assert {
        f"{environment['slug']}|/packer/rhel|PKR_VAR_rhsm_organization"
        for environment in automation.ENVIRONMENTS
    } <= set(state["secrets"])
    assert all(
        item
        == {
            "placeholder": True,
            "comment": automation.PLACEHOLDER_COMMENT,
        }
        for item in state["secret_metadata"].values()
    )
    assert (
        sum(method == "POST" for method, _path in state["requests"]) == expected_count
    )
    assert all(
        path.startswith("/api/v4/secrets/") for _method, path in state["requests"]
    )
    assert automation.PLACEHOLDER_PREFIX not in result.stdout + result.stderr
    assert "administrator@vsphere.local" not in result.stdout + result.stderr
    assert automation.PLACEHOLDER_PREFIX not in metadata.read_text()
    assert automation.PLACEHOLDER_PREFIX not in state_path.read_text()
    assert "administrator@vsphere.local" not in state_path.read_text()
    assert (
        automation.PLACEHOLDER_PREFIX
        not in Path(environment["FAKE_ARGV_LOG"]).read_text()
    )
    assert_absent(token, result.stdout, result.stderr)
    assert_absent_from_files(token, tmp_path, ROOT)


@pytest.mark.parametrize(
    ("group", "expected_keys"),
    [
        ("vsphere", {"PKR_VAR_vsphere_username", "PKR_VAR_vsphere_password"}),
        (
            "proxy",
            {
                "PKR_VAR_communicator_proxy_username",
                "PKR_VAR_communicator_proxy_password",
            },
        ),
        (
            "windows",
            {
                "PKR_VAR_vm_inst_os_key_standard",
                "PKR_VAR_vm_inst_os_key_datacenter",
                "PKR_VAR_vm_inst_os_key_pro",
                "PKR_VAR_vm_inst_os_key_ent",
            },
        ),
        (
            "rhel",
            {"PKR_VAR_rhsm_activation_key", "PKR_VAR_rhsm_organization"},
        ),
        ("sles", {"PKR_VAR_scc_email", "PKR_VAR_scc_code"}),
        ("hcp", {"HCP_CLIENT_ID", "HCP_CLIENT_SECRET", "HCP_PROJECT_ID"}),
    ],
)
def test_configure_group_selection_uses_only_approved_mapping(
    fake_provider: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    group: str,
    expected_keys: set[str],
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata, environments=("dev",), groups=(group,), mode="dummy"
        ),
        env=configurator_environment(environment, token),
    )

    assert result.returncode == 0, result.stderr
    state = json.loads(state_path.read_text())
    assert {
        identity.rsplit("|", 1)[1] for identity in state["secrets"]
    } == expected_keys


def test_scc_sensitive_values_share_the_approved_sles_path() -> None:
    assert automation.KEY_PATHS["PKR_VAR_scc_email"] == "/packer/sles"
    assert automation.KEY_PATHS["PKR_VAR_scc_code"] == "/packer/sles"


def test_configure_repeated_environments_are_restricted_and_deduplicated(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata,
            environments=("prod", "dev", "prod"),
            groups=("hcp", "rhel"),
            mode="dummy",
        ),
        env=configurator_environment(environment, token),
    )

    assert result.returncode == 0, result.stderr
    state = json.loads(state_path.read_text())
    assert len(state["secrets"]) == 10
    assert {identity.split("|", 1)[0] for identity in state["secrets"]} == {
        "dev",
        "prod",
    }


def test_configure_dummy_creates_only_missing_and_is_idempotent(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    configured = seed_remote_secret(state_path, "dev", "HCP_CLIENT_ID", "configured")
    placeholder = seed_remote_secret(
        state_path, "dev", "HCP_CLIENT_SECRET", "placeholder"
    )
    before = json.loads(state_path.read_text())["secrets"].copy()
    token = SecretCanary(secrets.token_urlsafe(44))
    arguments = configure_arguments(
        metadata, environments=("dev",), groups=("hcp",), mode="dummy"
    )

    first = invoke(
        CONFIGURE,
        *arguments,
        env=configurator_environment(environment, token),
    )
    first_state = json.loads(state_path.read_text())
    first_posts = sum(method == "POST" for method, _path in first_state["requests"])
    second = invoke(
        CONFIGURE,
        *arguments,
        env=configurator_environment(environment, token),
    )
    final_state = json.loads(state_path.read_text())

    assert first.returncode == second.returncode == 0
    assert first_posts == 1
    assert sum(method == "POST" for method, _path in final_state["requests"]) == 1
    assert final_state["secrets"][configured] == before[configured]
    assert final_state["secrets"][placeholder] == before[placeholder]
    assert len(final_state["secrets"]) == 3


def test_configure_check_reports_safe_states_and_is_read_only(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    windows_keys = [
        key
        for key, path in automation.KEY_PATHS.items()
        if automation.key_group(key, path) == "windows"
    ]
    seed_remote_secret(state_path, "dev", windows_keys[1], "placeholder")
    seed_remote_secret(state_path, "dev", windows_keys[2], "configured")
    write_metadata(
        metadata,
        pending_operations=[pending_entry("dev", windows_keys[3], "update")],
    )
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata, environments=("dev",), groups=("windows",), mode="check"
        ),
        env=configurator_environment(environment, token),
    )

    assert result.returncode == 3
    for key, state_name in zip(
        windows_keys,
        ("missing", "placeholder", "configured", "pending"),
        strict=True,
    ):
        assert f"key={key} state={state_name}" in result.stdout
    state = json.loads(state_path.read_text())
    assert {method for method, _path in state["requests"]} == {"GET"}
    assert not any(method in {"POST", "PATCH"} for method, _path in state["requests"])
    assert automation.PLACEHOLDER_PREFIX not in result.stdout + result.stderr

    configured_identities = {
        seed_remote_secret(
            state_path, "prod", "PKR_VAR_rhsm_activation_key", "configured"
        ),
        seed_remote_secret(
            state_path, "prod", "PKR_VAR_rhsm_organization", "configured"
        ),
    }
    configured = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata, environments=("prod",), groups=("rhel",), mode="check"
        ),
        env=configurator_environment(environment, token),
    )
    assert configured.returncode == 0
    for configured_identity in configured_identities:
        assert (
            f"key={configured_identity.rsplit('|', 1)[1]} state=configured"
            in configured.stdout
        )


def test_configure_interactive_hidden_prompt_allows_empty_skip_and_placeholder_update(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    token = SecretCanary(secrets.token_urlsafe(44))
    env = configurator_environment(environment, token)
    arguments = configure_arguments(metadata, environments=("dev",), groups=("rhel",))
    prompt = (
        b"Secret value for key=PKR_VAR_rhsm_activation_key env=dev "
        b"path=/packer/rhel (empty skips): "
    )
    organization_prompt = (
        b"Secret value for key=PKR_VAR_rhsm_organization env=dev "
        b"path=/packer/rhel (empty skips): "
    )

    skipped_status, skipped_output, skipped_echo = invoke_pty(
        CONFIGURE,
        *arguments,
        env=env,
        interactions=[(prompt, b"\n"), (organization_prompt, b"\n")],
    )
    assert skipped_status == 3
    assert skipped_echo
    assert "state=missing" in skipped_output
    assert json.loads(state_path.read_text())["secrets"] == {}

    identity = seed_remote_secret(
        state_path, "dev", "PKR_VAR_rhsm_activation_key", "placeholder"
    )
    seed_remote_secret(state_path, "dev", "PKR_VAR_rhsm_organization", "configured")
    value = SecretCanary(secrets.token_urlsafe(44))
    updated_status, updated_output, updated_echo = invoke_pty(
        CONFIGURE,
        *arguments,
        env=env,
        interactions=[(prompt, b"")],
        typeahead=f"{value}\n".encode(),
        xtrace=True,
    )
    assert updated_status == 0
    assert updated_echo
    state = json.loads(state_path.read_text())
    assert state["secrets"][identity] == digest(value)
    assert state["secret_metadata"][identity] == {
        "placeholder": False,
        "comment": "",
    }
    assert "state=configured" in updated_output
    assert_absent(value, updated_output, metadata.read_text())
    assert_absent_from_files(value, tmp_path, ROOT)


def test_configure_requires_explicit_flag_to_replace_existing_secret(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    identity = seed_remote_secret(state_path, "dev", "PKR_VAR_scc_code", "configured")
    seed_remote_secret(state_path, "dev", "PKR_VAR_scc_email", "configured")
    original_hash = json.loads(state_path.read_text())["secrets"][identity]
    token = SecretCanary(secrets.token_urlsafe(44))
    env = configurator_environment(environment, token)
    base_arguments = configure_arguments(
        metadata, environments=("dev",), groups=("sles",)
    )

    skipped = invoke(CONFIGURE, *base_arguments, env=env)
    assert skipped.returncode == 0
    assert json.loads(state_path.read_text())["secrets"][identity] == original_hash

    replacement = SecretCanary(secrets.token_urlsafe(44))
    prompt = (
        b"Secret value for key=PKR_VAR_scc_code env=dev "
        b"path=/packer/sles (empty skips): "
    )
    status, output, echo_restored = invoke_pty(
        CONFIGURE,
        *configure_arguments(
            metadata,
            environments=("dev",),
            groups=("sles",),
            replace_existing=True,
        ),
        env=env,
        interactions=[
            (
                (
                    b"Secret value for key=PKR_VAR_scc_email env=dev "
                    b"path=/packer/sles (empty skips): "
                ),
                b"\n",
            ),
            (prompt, f"{replacement}\n".encode()),
        ],
    )
    assert status == 0
    assert echo_restored
    assert json.loads(state_path.read_text())["secrets"][identity] == digest(
        replacement
    )
    assert_absent(replacement, output, metadata.read_text())
    assert_absent_from_files(replacement, tmp_path, ROOT)


@pytest.mark.parametrize("mode", ["dummy", "check"])
def test_configure_rejects_replace_existing_outside_interactive_mode(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path, mode: str
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    token = SecretCanary(secrets.token_urlsafe(44))
    result = invoke(
        CONFIGURE,
        *configure_arguments(metadata, mode=mode, replace_existing=True),
        env=configurator_environment(environment, token),
    )
    assert result.returncode == 2
    assert json.loads(state_path.read_text())["requests"] == []

    mutually_exclusive = invoke(
        CONFIGURE,
        "--metadata",
        str(metadata),
        "--dummy",
        "--check",
        env=configurator_environment(environment, token),
    )
    assert mutually_exclusive.returncode == 2
    assert json.loads(state_path.read_text())["requests"] == []


def test_configure_pending_approval_is_safe_and_rerun_is_idempotent(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    state = json.loads(state_path.read_text())
    state["approval_at"] = 1
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))
    arguments = configure_arguments(
        metadata,
        environments=("dev",),
        groups=("rhel", "sles"),
        mode="dummy",
    )

    first = invoke(
        CONFIGURE,
        *arguments,
        env=configurator_environment(environment, token),
    )
    first_state = json.loads(state_path.read_text())
    first_writes = sum(
        method in {"POST", "PATCH"} for method, _path in first_state["requests"]
    )
    first_request_count = len(first_state["requests"])
    second = invoke(
        CONFIGURE,
        *arguments,
        env=configurator_environment(environment, token),
    )
    final_state = json.loads(state_path.read_text())

    assert first.returncode == second.returncode == 3
    assert "state=pending" in first.stdout
    assert first_writes == 4
    assert (
        sum(method in {"POST", "PATCH"} for method, _path in final_state["requests"])
        == first_writes
    )
    assert len(final_state["secrets"]) == 3
    metadata_payload = json.loads(metadata.read_text())
    assert metadata_payload["pendingOperations"] == [
        pending_entry("dev", "PKR_VAR_rhsm_activation_key")
    ]
    assert final_state["requests"][first_request_count:] == [
        ["GET", "/api/v4/secrets/PKR_VAR_rhsm_organization"],
        ["GET", "/api/v4/secrets/PKR_VAR_scc_email"],
        ["GET", "/api/v4/secrets/PKR_VAR_scc_code"],
    ]


def test_configure_acknowledges_exact_operator_confirmed_pending_resolution(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    entries = [
        pending_entry("dev", "PKR_VAR_rhsm_activation_key", "create", "approval-one"),
        pending_entry("dev", "PKR_VAR_scc_code", "update", "approval-two"),
    ]
    write_metadata(metadata, pending_operations=entries)
    seed_remote_secret(state_path, "dev", "PKR_VAR_scc_code", "configured")
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata,
            environments=("dev",),
            mode="acknowledge-pending",
            path="/packer/rhel",
            key="PKR_VAR_rhsm_activation_key",
        ),
        env=configurator_environment(environment, token),
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout == (
        "operator-confirmed pending resolution env=dev path=/packer/rhel "
        "key=PKR_VAR_rhsm_activation_key\n"
    )
    payload = json.loads(metadata.read_text())
    assert payload["pendingOperations"] == [entries[1]]
    assert "approval-one" not in result.stdout + result.stderr
    assert json.loads(state_path.read_text())["requests"] == [
        ["GET", "/api/v4/secrets/PKR_VAR_rhsm_activation_key"]
    ]


@pytest.mark.parametrize(
    ("environment_name", "path", "key", "groups"),
    [
        ("dev", "/packer/sles", "PKR_VAR_rhsm_activation_key", ()),
        ("staging", "/packer/rhel", "PKR_VAR_rhsm_activation_key", ()),
        ("dev", "/packer/rhel", "PKR_VAR_rhsm_activation_key", ("rhel",)),
    ],
)
def test_configure_rejects_invalid_or_mismatched_pending_acknowledgment(
    fake_provider: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    environment_name: str,
    path: str,
    key: str,
    groups: tuple[str, ...],
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    entry = pending_entry("dev", "PKR_VAR_rhsm_activation_key")
    write_metadata(metadata, pending_operations=[entry])
    original = metadata.read_bytes()
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata,
            environments=(environment_name,),
            groups=groups,
            mode="acknowledge-pending",
            path=path,
            key=key,
        ),
        env=configurator_environment(environment, token),
    )

    assert result.returncode == 2
    assert metadata.read_bytes() == original
    assert json.loads(state_path.read_text())["requests"] == []


@pytest.mark.parametrize("approval_id", ["bad approval id", "a" * 257])
def test_configure_rejects_malformed_or_oversized_approval_id(
    fake_provider: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    approval_id: str,
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    state = json.loads(state_path.read_text())
    state["approval"] = True
    state["approval_id"] = approval_id
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata, environments=("dev",), groups=("rhel",), mode="dummy"
        ),
        env=configurator_environment(environment, token),
    )

    assert result.returncode == 1
    assert "secret approval schema is invalid" in result.stderr
    assert approval_id not in result.stdout + result.stderr
    assert "pendingOperations" not in json.loads(metadata.read_text())
    assert_absent(token, result.stdout, result.stderr, metadata.read_text())


def test_concurrent_configure_records_one_pending_submission(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    state = json.loads(state_path.read_text())
    state["approval"] = True
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))
    command = [
        str(CONFIGURE),
        *configure_arguments(
            metadata, environments=("dev",), groups=("rhel",), mode="dummy"
        ),
    ]
    env = configurator_environment(environment, token)

    processes = [
        subprocess.Popen(
            command,
            cwd=ROOT,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(2)
    ]
    results = [process.communicate(timeout=20) for process in processes]

    assert [process.returncode for process in processes] == [3, 3]
    assert json.loads(state_path.read_text())["secret_write_count"] == 2
    assert json.loads(metadata.read_text())["pendingOperations"] == [
        pending_entry("dev", "PKR_VAR_rhsm_activation_key"),
        pending_entry("dev", "PKR_VAR_rhsm_organization"),
    ]
    for stdout, stderr in results:
        assert_absent(token, stdout, stderr)


def test_concurrent_writers_submit_and_track_at_most_one_approval(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    state = json.loads(state_path.read_text())
    state["approval"] = True
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    barrier = tmp_path / "writer-barrier"
    token = SecretCanary(secrets.token_urlsafe(44))
    values = [
        SecretCanary(secrets.token_urlsafe(44)),
        SecretCanary(secrets.token_urlsafe(44)),
    ]
    env = {
        **configurator_environment(environment, token),
        "FAKE_SECRET_WRITE_BARRIER": str(barrier),
        "FAKE_SECRET_WRITE_DELAY": "0.5",
    }
    command = [
        str(WRITE),
        *writer_arguments(metadata, "/packer/rhel", "PKR_VAR_rhsm_activation_key"),
    ]

    first = subprocess.Popen(
        command,
        cwd=ROOT,
        env=env,
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert first.stdin is not None
    first.stdin.write(f"{values[0]}\n")
    first.stdin.close()
    first.stdin = None
    wait_for_path(barrier)
    second = subprocess.Popen(
        command,
        cwd=ROOT,
        env=env,
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    second_output = second.communicate(input=f"{values[1]}\n", timeout=20)
    first_output = first.communicate(timeout=20)

    assert first.returncode == second.returncode == 3
    assert json.loads(state_path.read_text())["secret_write_count"] == 1
    assert json.loads(metadata.read_text())["pendingOperations"] == [
        pending_entry("dev", "PKR_VAR_rhsm_activation_key")
    ]
    assert "pending approval" in first_output[1]
    assert "operator-tracked pending operation" in second_output[1]
    retained = (
        metadata.read_text()
        + state_path.read_text()
        + Path(environment["FAKE_ARGV_LOG"]).read_text()
    )
    for canary in (token, *values):
        assert_absent(canary, *first_output, *second_output, retained)
        assert_absent_from_files(canary, tmp_path, ROOT)


def test_concurrent_configure_blocks_writer_duplicate_submission(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    state = json.loads(state_path.read_text())
    state["approval"] = True
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    barrier = tmp_path / "configure-writer-barrier"
    token = SecretCanary(secrets.token_urlsafe(44))
    writer_value = SecretCanary(secrets.token_urlsafe(44))
    env = {
        **configurator_environment(environment, token),
        "FAKE_SECRET_WRITE_BARRIER": str(barrier),
        "FAKE_SECRET_WRITE_DELAY": "0.5",
    }
    configure_command = [
        str(CONFIGURE),
        *configure_arguments(
            metadata, environments=("dev",), groups=("rhel",), mode="dummy"
        ),
    ]
    writer_command = [
        str(WRITE),
        *writer_arguments(metadata, "/packer/rhel", "PKR_VAR_rhsm_activation_key"),
    ]

    configure_process = subprocess.Popen(
        configure_command,
        cwd=ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    wait_for_path(barrier)
    writer_process = subprocess.Popen(
        writer_command,
        cwd=ROOT,
        env=env,
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    writer_output = writer_process.communicate(input=f"{writer_value}\n", timeout=20)
    configure_output = configure_process.communicate(timeout=20)

    assert configure_process.returncode == writer_process.returncode == 3
    assert json.loads(state_path.read_text())["secret_write_count"] == 2
    assert json.loads(metadata.read_text())["pendingOperations"] == [
        pending_entry("dev", "PKR_VAR_rhsm_activation_key"),
        pending_entry("dev", "PKR_VAR_rhsm_organization"),
    ]
    assert "state=pending" in configure_output[0]
    assert "operator-tracked pending operation" in writer_output[1]
    retained = (
        metadata.read_text()
        + state_path.read_text()
        + Path(environment["FAKE_ARGV_LOG"]).read_text()
    )
    for canary in (token, writer_value):
        assert_absent(canary, *configure_output, *writer_output, retained)
        assert_absent_from_files(canary, tmp_path, ROOT)


def test_configure_partial_failure_rerun_skips_completed_entries(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    state = json.loads(state_path.read_text())
    state["fail_secret_write_at"] = 2
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))
    arguments = configure_arguments(
        metadata,
        environments=("dev",),
        groups=("rhel", "sles"),
        mode="dummy",
    )

    failed = invoke(
        CONFIGURE,
        *arguments,
        env=configurator_environment(environment, token),
    )
    partial_state = json.loads(state_path.read_text())
    completed_identity, completed_hash = next(iter(partial_state["secrets"].items()))
    partial_state.pop("fail_secret_write_at")
    partial_state["secret_write_count"] = 0
    state_path.write_text(
        json.dumps(partial_state, separators=(",", ":"), sort_keys=True)
    )
    rerun = invoke(
        CONFIGURE,
        *arguments,
        env=configurator_environment(environment, token),
    )
    final_state = json.loads(state_path.read_text())

    assert failed.returncode == 1
    assert "secret write was rejected" in failed.stderr
    assert rerun.returncode == 0, rerun.stderr
    assert len(final_state["secrets"]) == 4
    assert final_state["secrets"][completed_identity] == completed_hash
    assert_absent(token, failed.stdout, failed.stderr, rerun.stdout, rerun.stderr)


def test_configure_malformed_lookup_fails_without_traceback_or_mutation(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    state = json.loads(state_path.read_text())
    state["malformed_secret_lookup"] = True
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata, environments=("dev",), groups=("rhel",), mode="check"
        ),
        env=configurator_environment(environment, token),
    )

    assert result.returncode == 1
    assert result.stdout == ""
    assert "secret lookup schema is invalid" in result.stderr
    assert "Traceback" not in result.stderr
    assert json.loads(state_path.read_text())["secrets"] == {}
    assert_absent(token, result.stdout, result.stderr)


def test_configure_timeout_discards_provider_body_and_canary(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    provider_canary = SecretCanary(secrets.token_urlsafe(44))
    state = json.loads(state_path.read_text())
    state["curl_timeout"] = True
    state["provider_canary"] = provider_canary
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))

    result = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata, environments=("dev",), groups=("rhel",), mode="check"
        ),
        env=configurator_environment(environment, token),
    )

    assert result.returncode == 1
    assert result.stdout == ""
    assert "provider request failed" in result.stderr
    assert "Traceback" not in result.stderr
    for canary in (provider_canary, token):
        assert_absent(canary, result.stdout, result.stderr)


def test_bootstrap_creates_and_reuses_identity_scoped_project(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    token = SecretCanary(secrets.token_urlsafe(40))
    metadata = metadata_path(tmp_path)
    first = bootstrap(environment, metadata, token)
    assert first.returncode == 0, first.stderr
    assert first.stdout.endswith(
        f"result healthy\nInfisical project metadata is ready at {metadata}\n"
    )
    assert first.stdout.count("result healthy\n") == 1
    payload = json.loads(metadata.read_text())
    assert payload["domain"] == "https://app.infisical.com"
    assert payload["organization_id"] == "organization-from-identity"
    assert payload["project_slug"] == "iac-p0-server-slug"
    assert stat.S_IMODE(metadata.stat().st_mode) == 0o600
    state = json.loads(state_path.read_text())
    assert [item["slug"] for item in state["projects"][0]["environments"]] == [
        "dev",
        "staging",
        "prod",
    ]
    for slug in ("dev", "staging", "prod"):
        assert state["folders"][f"{slug}|/"] == ["packer"]
        assert set(state["folders"][f"{slug}|/packer"]) == {
            "vsphere",
            "windows",
            "rhel",
            "sles",
            "hcp",
        }
    mutation_count = sum(method == "POST" for method, _path in state["requests"])
    assert mutation_count > 0
    assert_final_healthy_verification(state)
    final_read_count = len(expected_health_urls())
    assert any(
        method == "POST" for method, _path in state["requests"][:-final_read_count]
    )
    assert all(
        method == "GET" for method, _path in state["requests"][-final_read_count:]
    )
    first_request_count = len(state["requests"])
    second = bootstrap(environment, metadata, token)
    assert second.returncode == 0, second.stderr
    assert second.stdout.endswith(
        f"result healthy\nInfisical project metadata is ready at {metadata}\n"
    )
    state = json.loads(state_path.read_text())
    assert (
        sum(method == "POST" for method, _path in state["requests"]) == mutation_count
    )
    assert all(
        method == "GET" for method, _path in state["requests"][first_request_count:]
    )
    assert_final_healthy_verification(state)
    argv = [
        json.loads(line)
        for line in Path(environment["FAKE_ARGV_LOG"]).read_text().splitlines()
    ]
    assert not any(arguments[:1] == ["login"] for arguments in argv)
    assert_absent(
        token,
        first.stdout,
        first.stderr,
        second.stdout,
        second.stderr,
        metadata.read_text(),
    )
    assert_absent_from_files(token, tmp_path, ROOT)


def test_bootstrap_dummy_secrets_reuses_one_auth_after_health_verification(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    client_id = "configurator-client-id"
    client_secret = SecretCanary(secrets.token_urlsafe(44))
    access_token = SecretCanary(secrets.token_urlsafe(44))
    env = {
        **environment,
        "INFISICAL_TEST_ACCESS_TOKEN": access_token,
        "INFISICAL_TEST_EXPECTED_DOMAIN": "https://app.infisical.com",
        "INFISICAL_TEST_EXPECTED_CLIENT_SECRET_HASH": digest(client_secret),
        "FAKE_TOKEN_HASH": digest(access_token),
    }
    arguments = (
        "--project",
        "iac-p0",
        "--metadata",
        str(metadata),
        "--dummy-secrets",
    )

    first_status, first_output, first_echo = invoke_pty(
        BOOTSTRAP,
        *arguments,
        env=env,
        interactions=[
            (b"Configurator Client ID: ", f"{client_id}\n".encode()),
            (b"Configurator Client Secret: ", f"{client_secret}\n".encode()),
        ],
        xtrace=True,
    )
    assert first_status == 0
    assert first_echo
    assert first_output.count("Configurator Client Secret: ") == 1
    assert "result healthy" in first_output
    assert "configure mode=dummy" in first_output
    assert "metadata is ready" in first_output
    state = json.loads(state_path.read_text())
    assert len(state["secrets"]) == len(automation.ENVIRONMENTS) * len(
        automation.KEY_PATHS
    )
    first_secret_index = next(
        index for index, url in enumerate(state["urls"]) if "/api/v4/secrets/" in url
    )
    assert (
        state["urls"][
            first_secret_index - len(expected_health_urls()) : first_secret_index
        ]
        == expected_health_urls()
    )
    assert not any(
        "/api/v4/secrets/" in url for url in state["urls"][:first_secret_index]
    )
    first_write_count = state["secret_write_count"]
    argv = [
        json.loads(line)
        for line in Path(environment["FAKE_ARGV_LOG"]).read_text().splitlines()
    ]
    assert sum(arguments[:1] == ["login"] for arguments in argv) == 1

    second_status, second_output, second_echo = invoke_pty(
        BOOTSTRAP,
        *arguments,
        env=env,
        interactions=[(b"Configurator Client Secret: ", f"{client_secret}\n".encode())],
    )
    assert second_status == 0
    assert second_echo
    assert second_output.count("Configurator Client Secret: ") == 1
    assert "Configurator Client ID: " not in second_output
    final_state = json.loads(state_path.read_text())
    assert final_state["secret_write_count"] == first_write_count
    argv = [
        json.loads(line)
        for line in Path(environment["FAKE_ARGV_LOG"]).read_text().splitlines()
    ]
    assert sum(arguments[:1] == ["login"] for arguments in argv) == 2
    for canary in (client_secret, access_token):
        assert_absent(canary, first_output, second_output, metadata.read_text())
        assert_absent_from_files(canary, tmp_path, ROOT)
    assert automation.PLACEHOLDER_PREFIX not in first_output + second_output


def test_bootstrap_dummy_pending_is_durable_without_success_or_resubmission(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    state = json.loads(state_path.read_text())
    state["approval_at"] = 1
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))

    first = bootstrap(environment, metadata, token, "--dummy-secrets")

    assert first.returncode == 3
    assert "result healthy" not in first.stdout
    assert "metadata is ready" not in first.stdout
    assert metadata.exists()
    payload = json.loads(metadata.read_text())
    assert payload["pendingOperations"] == [
        pending_entry("dev", "PKR_VAR_vsphere_username")
    ]
    assert automation.PLACEHOLDER_PREFIX not in metadata.read_text()
    assert_absent(token, first.stdout, first.stderr, metadata.read_text())
    first_state = json.loads(state_path.read_text())
    write_count = first_state["secret_write_count"]
    first_url_count = len(first_state["urls"])

    second = bootstrap(environment, metadata, token, "--dummy-secrets")

    assert second.returncode == 3
    assert "result healthy" not in second.stdout
    assert "metadata is ready" not in second.stdout
    final_state = json.loads(state_path.read_text())
    assert final_state["secret_write_count"] == write_count
    second_urls = final_state["urls"][first_url_count:]
    matching_urls = [
        url
        for url in second_urls
        if urlsplit(url).path == "/api/v4/secrets/PKR_VAR_vsphere_username"
        and parse_qs(urlsplit(url).query).get("environment") == ["dev"]
    ]
    assert matching_urls == [], matching_urls
    assert json.loads(metadata.read_text())["pendingOperations"] == [
        pending_entry("dev", "PKR_VAR_vsphere_username")
    ]


def test_pending_ledger_survives_unrelated_write_status_and_bootstrap(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    seed_status_state(state_path)
    metadata = metadata_path(tmp_path)
    entry = pending_entry("dev", "PKR_VAR_rhsm_activation_key")
    write_metadata(metadata, pending_operations=[entry])
    token = SecretCanary(secrets.token_urlsafe(44))
    env = configurator_environment(environment, token)
    value = SecretCanary(secrets.token_urlsafe(44))

    written = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/hcp", "HCP_PROJECT_ID"),
        env=env,
        input_value=f"{value}\n",
    )
    assert written.returncode == 0, written.stderr
    assert json.loads(metadata.read_text())["pendingOperations"] == [entry]

    checked = invoke(STATUS, *status_arguments(metadata), env=env)
    assert checked.returncode == 0, checked.stderr
    assert json.loads(metadata.read_text())["pendingOperations"] == [entry]

    bootstrapped = bootstrap(environment, metadata, token)
    assert bootstrapped.returncode == 0, bootstrapped.stderr
    assert json.loads(metadata.read_text())["pendingOperations"] == [entry]

    request_count = len(json.loads(state_path.read_text())["requests"])
    blocked = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/rhel", "PKR_VAR_rhsm_activation_key"),
        env=env,
        input_value=f"{value}\n",
    )
    assert blocked.returncode == 3
    assert "operator-tracked pending operation" in blocked.stderr
    assert len(json.loads(state_path.read_text())["requests"]) == request_count
    assert_absent(value, written.stdout, written.stderr, blocked.stdout, blocked.stderr)


def test_bootstrap_dummy_partial_failure_does_not_report_success_and_reruns(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    state = json.loads(state_path.read_text())
    state["fail_secret_write_at"] = 2
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))

    failed = bootstrap(environment, metadata, token, "--dummy-secrets")
    assert failed.returncode == 1
    assert "metadata is ready" not in failed.stdout
    assert not metadata.exists()
    partial_state = json.loads(state_path.read_text())
    assert len(partial_state["secrets"]) == 1
    completed_identity, completed_hash = next(iter(partial_state["secrets"].items()))
    partial_state.pop("fail_secret_write_at")
    partial_state["secret_write_count"] = 0
    state_path.write_text(
        json.dumps(partial_state, separators=(",", ":"), sort_keys=True)
    )

    rerun = bootstrap(environment, metadata, token, "--dummy-secrets")
    assert rerun.returncode == 0, rerun.stderr
    assert metadata.exists()
    rerun_state = json.loads(state_path.read_text())
    assert rerun_state["secrets"][completed_identity] == completed_hash
    write_count = rerun_state["secret_write_count"]
    idempotent = bootstrap(environment, metadata, token, "--dummy-secrets")
    assert idempotent.returncode == 0, idempotent.stderr
    assert json.loads(state_path.read_text())["secret_write_count"] == write_count
    assert_absent(
        token,
        failed.stdout,
        failed.stderr,
        rerun.stdout,
        rerun.stderr,
        idempotent.stdout,
        idempotent.stderr,
    )


@pytest.mark.parametrize(
    ("failure", "expected_status"),
    [("drift", 3), ("provider", 5), ("schema", 6)],
)
@pytest.mark.parametrize("existing_metadata", [False, True])
def test_bootstrap_final_verification_is_metadata_failure_atomic(
    fake_provider: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    failure: str,
    expected_status: int,
    existing_metadata: bool,
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    state = json.loads(state_path.read_text())
    state["final_verification_failure"] = failure
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    secrets_to_check: list[SecretCanary] = []
    original_metadata: bytes | None = None

    if existing_metadata:
        seed_status_state(state_path)
        state = json.loads(state_path.read_text())
        state["final_verification_failure"] = failure
        state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
        write_metadata(metadata)
        original_metadata = metadata.read_bytes()
        client_secret = SecretCanary(secrets.token_urlsafe(44))
        access_token = SecretCanary(secrets.token_urlsafe(44))
        secrets_to_check.extend((client_secret, access_token))
        env = {
            **environment,
            "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID": "configurator-client-id",
            "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET": client_secret,
            "INFISICAL_TEST_ACCESS_TOKEN": access_token,
            "INFISICAL_TEST_EXPECTED_DOMAIN": "https://app.infisical.com",
            "FAKE_TOKEN_HASH": digest(access_token),
        }
        result = invoke(
            BOOTSTRAP,
            "--project",
            "iac-p0",
            "--metadata",
            str(metadata),
            env=env,
        )
    else:
        token = SecretCanary(secrets.token_urlsafe(44))
        secrets_to_check.append(token)
        result = bootstrap(environment, metadata, token)

    assert result.returncode == expected_status
    assert "metadata is ready" not in result.stdout
    assert "Traceback" not in result.stderr
    assert list(metadata.parent.glob(".infisical-metadata.*")) == []
    if existing_metadata:
        assert metadata.read_bytes() == original_metadata
        assert "configuratorClientId" not in json.loads(metadata.read_text())
    else:
        assert not metadata.exists()

    final_state = json.loads(state_path.read_text())
    assert not any("/secrets" in url for url in final_state["urls"])
    if existing_metadata:
        assert not any(method == "POST" for method, _path in final_state["requests"])
    else:
        last_mutation = max(
            index
            for index, (method, _path) in enumerate(final_state["requests"])
            if method == "POST"
        )
        assert all(
            method == "GET"
            for method, _path in final_state["requests"][last_mutation + 1 :]
        )
    argv = [
        json.loads(line)
        for line in Path(environment["FAKE_ARGV_LOG"]).read_text().splitlines()
    ]
    expected_logins = 1 if existing_metadata else 0
    assert sum(arguments[:1] == ["login"] for arguments in argv) == expected_logins
    for canary in secrets_to_check:
        assert_absent(
            canary,
            result.stdout,
            result.stderr,
            metadata.read_text() if metadata.exists() else "",
        )
        assert_absent_from_files(canary, tmp_path, ROOT)


def test_http_and_organization_selector_rejected_before_provider(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    token = SecretCanary(secrets.token_urlsafe(40))
    metadata = metadata_path(tmp_path)
    http = bootstrap(environment, metadata, token, "--domain", "http://localhost:8080")
    selector = bootstrap(environment, metadata, token, "--organization-id", "other-org")
    assert http.returncode == selector.returncode == 2
    write_metadata(metadata, "http://localhost:8080")
    writer_value = SecretCanary(secrets.token_urlsafe(42))
    writer = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/vsphere", "PKR_VAR_vsphere_password"),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
        input_value=f"{writer_value}\n",
    )
    runner = invoke(
        RUN,
        "--metadata",
        str(metadata),
        "--env",
        "dev",
        "--path",
        "/packer/vsphere",
        "--",
        "true",
        env={**environment, "INFISICAL_TOKEN": ""},
    )
    assert writer.returncode == runner.returncode == 2
    assert json.loads(state_path.read_text())["requests"] == []
    assert_absent(
        token,
        http.stdout,
        http.stderr,
        selector.stdout,
        selector.stderr,
        writer.stdout,
        writer.stderr,
        runner.stdout,
        runner.stderr,
    )
    assert_absent(writer_value, writer.stdout, writer.stderr)


def test_environment_name_slug_drift_fails_before_mutation(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    state = json.loads(state_path.read_text())
    state["projects"] = [
        {
            "id": "project-id-1",
            "slug": "iac-p0-server-slug",
            "name": "iac-p0",
            "orgId": "organization-from-identity",
            "environments": [{"id": "environment-dev", "name": "Wrong", "slug": "dev"}],
        }
    ]
    state_path.write_text(json.dumps(state))
    token = SecretCanary(secrets.token_urlsafe(40))
    result = bootstrap(environment, metadata_path(tmp_path), token)
    assert result.returncode != 0
    state = json.loads(state_path.read_text())
    assert not any(method == "POST" for method, _path in state["requests"])
    assert "name and slug" in result.stderr
    assert_absent(token, result.stdout, result.stderr)


def test_bootstrap_rejects_symlink_and_malformed_provider_output(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    token = SecretCanary(secrets.token_urlsafe(40))
    target = tmp_path / "target.json"
    target.write_text("untouched")
    symlink = tmp_path / "metadata.json"
    symlink.symlink_to(target)
    rejected = bootstrap(environment, symlink, token)
    assert rejected.returncode != 0
    assert target.read_text() == "untouched"
    state = json.loads(state_path.read_text())
    state["malformed_projects"] = True
    state_path.write_text(json.dumps(state))
    malformed = bootstrap(environment, metadata_path(tmp_path), token)
    assert malformed.returncode != 0
    assert not metadata_path(tmp_path).exists()
    assert_absent(
        token, rejected.stdout, rejected.stderr, malformed.stdout, malformed.stderr
    )


@pytest.mark.parametrize(
    "project", ["iac-p", "iac-p01", "iac-p-1", "other-p0", "iac-p0 extra"]
)
def test_bootstrap_rejects_malformed_project_names(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path, project: str
) -> None:
    environment, state_path, _target = fake_provider
    token = SecretCanary(secrets.token_urlsafe(40))
    result = invoke(
        BOOTSTRAP,
        "--project",
        project,
        "--metadata",
        str(metadata_path(tmp_path)),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
    )
    assert result.returncode == 2
    assert json.loads(state_path.read_text())["requests"] == []


def test_configurator_auth_fails_actionably_without_tty(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    canary = SecretCanary(secrets.token_urlsafe(44))
    env = {
        **environment,
        "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET": canary,
    }
    bootstrap_metadata = tmp_path / "bootstrap/metadata.json"
    bootstrap_result = invoke(
        BOOTSTRAP,
        "--project",
        "iac-p0",
        "--metadata",
        str(bootstrap_metadata),
        env=env,
    )
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    writer_result = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/vsphere", "PKR_VAR_vsphere_password"),
        env=env,
        input_value=f"{canary}\n",
    )
    expected = (
        "infisical automation failed: Configurator Client ID is required through "
        "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID or an interactive TTY\n"
    )
    assert bootstrap_result.returncode == writer_result.returncode == 1
    assert bootstrap_result.stdout == writer_result.stdout == ""
    assert bootstrap_result.stderr == writer_result.stderr == expected
    assert json.loads(state_path.read_text())["requests"] == []
    assert_absent(canary, bootstrap_result.stderr, writer_result.stderr)


def test_configurator_first_run_prompts_then_reuses_metadata_client_id(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    client_id = "configurator-client-id"
    client_secret = SecretCanary(secrets.token_urlsafe(44))
    access_token = SecretCanary(secrets.token_urlsafe(44))
    metadata = metadata_path(tmp_path)
    env = {
        **environment,
        "INFISICAL_TEST_ACCESS_TOKEN": access_token,
        "INFISICAL_TEST_EXPECTED_DOMAIN": "https://app.infisical.com",
        "INFISICAL_TEST_EXPECTED_CLIENT_SECRET_HASH": digest(client_secret),
        "FAKE_TOKEN_HASH": digest(access_token),
    }
    first_status, first_output, first_echo_restored = invoke_pty(
        BOOTSTRAP,
        "--project",
        "iac-p0",
        "--metadata",
        str(metadata),
        env=env,
        interactions=[
            (b"Configurator Client ID: ", f"{client_id}\n".encode()),
            (b"Configurator Client Secret: ", f"{client_secret}\n".encode()),
        ],
        xtrace=True,
    )
    assert first_status == 0
    assert first_echo_restored
    assert first_output.count("Configurator Client Secret: ") == 1
    assert first_output.count("result healthy") == 1
    first_argv = [
        json.loads(line)
        for line in Path(environment["FAKE_ARGV_LOG"]).read_text().splitlines()
    ]
    assert sum(arguments[:1] == ["login"] for arguments in first_argv) == 1
    assert_final_healthy_verification(json.loads(state_path.read_text()))
    payload = json.loads(metadata.read_text())
    assert payload["configuratorClientId"] == client_id
    assert stat.S_IMODE(metadata.stat().st_mode) == 0o600
    assert_absent(client_secret, first_output, metadata.read_text())
    assert_absent(access_token, first_output, metadata.read_text())

    second_status, second_output, second_echo_restored = invoke_pty(
        BOOTSTRAP,
        "--project",
        "iac-p0",
        "--metadata",
        str(metadata),
        env=env,
        interactions=[(b"Configurator Client Secret: ", f"{client_secret}\n".encode())],
    )
    assert second_status == 0
    assert second_echo_restored
    assert "Configurator Client ID: " not in second_output
    assert second_output.count("Configurator Client Secret: ") == 1
    assert second_output.count("result healthy") == 1
    argv_log = Path(environment["FAKE_ARGV_LOG"]).read_text()
    argv = [json.loads(line) for line in argv_log.splitlines()]
    assert sum(arguments[:1] == ["login"] for arguments in argv) == 2
    assert_final_healthy_verification(json.loads(state_path.read_text()))
    for value in (client_id, client_secret, access_token):
        assert_absent(value, argv_log)
    for value in (client_secret, access_token):
        assert_absent(value, second_output, metadata.read_text())
        assert_absent_from_files(value, tmp_path, ROOT)


def test_configurator_secret_typeahead_is_hidden_and_authenticated(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, _target = fake_provider
    bootstrap_token = SecretCanary(secrets.token_urlsafe(44))
    metadata = metadata_path(tmp_path)
    seeded = bootstrap(environment, metadata, bootstrap_token)
    assert seeded.returncode == 0, seeded.stderr
    payload = json.loads(metadata.read_text())
    payload["configuratorClientId"] = "configurator-client-id"
    metadata.write_text(
        json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n"
    )

    client_secret = SecretCanary(secrets.token_urlsafe(44))
    access_token = SecretCanary(secrets.token_urlsafe(44))
    env = {
        **environment,
        "INFISICAL_TEST_ACCESS_TOKEN": access_token,
        "INFISICAL_TEST_EXPECTED_DOMAIN": "https://app.infisical.com",
        "INFISICAL_TEST_EXPECTED_CLIENT_SECRET_HASH": digest(client_secret),
        "FAKE_TOKEN_HASH": digest(access_token),
    }
    status, output, echo_restored = invoke_pty(
        BOOTSTRAP,
        "--project",
        "iac-p0",
        "--metadata",
        str(metadata),
        env=env,
        interactions=[(b"Configurator Client Secret: ", b"")],
        typeahead=f"{client_secret}\n".encode(),
    )
    assert status == 0
    assert echo_restored
    assert_absent(client_secret, output, metadata.read_text())
    assert_absent(access_token, output, metadata.read_text())
    assert_absent_from_files(client_secret, tmp_path, ROOT)
    assert_absent_from_files(access_token, tmp_path, ROOT)


def test_configurator_secret_interrupt_restores_terminal_echo(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata, configurator_client_id="configurator-client-id")
    status, _output, echo_restored = invoke_pty(
        BOOTSTRAP,
        "--project",
        "iac-p0",
        "--metadata",
        str(metadata),
        env=environment,
        interactions=[(b"Configurator Client Secret: ", None)],
    )
    assert status != 0
    assert echo_restored


def test_writer_stdin_is_distinct_from_hidden_configurator_tty(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    bootstrap_token = SecretCanary(secrets.token_urlsafe(44))
    metadata = metadata_path(tmp_path)
    seeded = bootstrap(environment, metadata, bootstrap_token)
    assert seeded.returncode == 0, seeded.stderr
    payload = json.loads(metadata.read_text())
    payload["configuratorClientId"] = "configurator-client-id"
    metadata.write_text(
        json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n"
    )

    client_secret = SecretCanary(secrets.token_urlsafe(44))
    writer_value = SecretCanary(secrets.token_urlsafe(44))
    access_token = SecretCanary(secrets.token_urlsafe(44))
    env = {
        **environment,
        "INFISICAL_TEST_ACCESS_TOKEN": access_token,
        "INFISICAL_TEST_EXPECTED_DOMAIN": "https://app.infisical.com",
        "INFISICAL_TEST_EXPECTED_CLIENT_SECRET_HASH": digest(client_secret),
        "FAKE_TOKEN_HASH": digest(access_token),
    }
    status, output, echo_restored = invoke_pty(
        WRITE,
        *writer_arguments(metadata, "/packer/vsphere", "PKR_VAR_vsphere_password"),
        env=env,
        interactions=[(b"Configurator Client Secret: ", f"{client_secret}\n".encode())],
        stdin_value=f"{writer_value}\n".encode(),
    )
    assert status == 0
    assert echo_restored
    state = json.loads(state_path.read_text())
    key = "dev|/packer/vsphere|PKR_VAR_vsphere_password"
    assert state["secrets"][key] == digest(writer_value)
    for value in (client_secret, writer_value, access_token):
        assert_absent(value, output, metadata.read_text())
        assert_absent_from_files(value, tmp_path, ROOT)


def test_writer_migrates_legacy_metadata_and_keeps_auth_off_secret_stdin(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    state = json.loads(state_path.read_text())
    state["projects"] = [
        {
            "id": "project-id-1",
            "slug": "iac-p0-server-slug",
            "name": "iac-p0",
            "orgId": "organization-from-identity",
            "environments": [],
        }
    ]
    state_path.write_text(json.dumps(state))
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    client_id = "configurator-client-id"
    client_secret = SecretCanary(secrets.token_urlsafe(44))
    access_token = SecretCanary(secrets.token_urlsafe(44))
    writer_value = SecretCanary(secrets.token_urlsafe(44))
    env = {
        **environment,
        "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID": client_id,
        "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET": client_secret,
        "INFISICAL_TEST_ACCESS_TOKEN": access_token,
        "INFISICAL_TEST_EXPECTED_DOMAIN": "https://app.infisical.com",
        "FAKE_TOKEN_HASH": digest(access_token),
    }
    result = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/vsphere", "PKR_VAR_vsphere_password"),
        env=env,
        input_value=f"{writer_value}\n",
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(metadata.read_text())
    assert payload["configuratorClientId"] == client_id
    argv_log = Path(environment["FAKE_ARGV_LOG"]).read_text()
    for value in (client_id, client_secret, access_token, writer_value):
        assert_absent(value, argv_log, result.stdout, result.stderr)
    for value in (client_secret, access_token, writer_value):
        assert_absent(value, metadata.read_text())
        assert_absent_from_files(value, tmp_path, ROOT)


def test_configurator_client_id_does_not_count_as_runtime_auth(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata, configurator_client_id="configurator-client-id")
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    result = invoke(
        RUN,
        "--metadata",
        str(metadata),
        "--env",
        "dev",
        "--path",
        "/packer/vsphere",
        "--",
        "true",
        env=runtime,
    )
    assert result.returncode == 1
    assert result.stderr == (
        f"infisical automation failed: local fallback file does not exist: {fallback}\n"
    )
    provider_state = json.loads(Path(environment["FAKE_PROVIDER_STATE"]).read_text())
    assert provider_state["requests"] == []
    assert not Path(environment["FAKE_ARGV_LOG"]).exists()


@pytest.mark.parametrize(
    "operations",
    [
        [pending_entry("dev", "PKR_VAR_rhsm_activation_key")]
        * (automation.MAX_PENDING_OPERATIONS + 1),
        [
            {
                **pending_entry("dev", "PKR_VAR_rhsm_activation_key"),
                "unexpected": "field",
            }
        ],
        [
            {
                **pending_entry("dev", "PKR_VAR_rhsm_activation_key"),
                "path": "/packer/sles",
            }
        ],
        [
            pending_entry("dev", "PKR_VAR_rhsm_activation_key"),
            pending_entry("dev", "PKR_VAR_rhsm_activation_key", "update"),
        ],
    ],
)
def test_metadata_rejects_unbounded_or_inconsistent_pending_ledger(
    tmp_path: Path, operations: list[dict[str, str]]
) -> None:
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    payload = json.loads(metadata.read_text())
    payload["pendingOperations"] = operations
    with pytest.raises(
        automation.AutomationError,
        match="metadata pending operations schema is invalid",
    ):
        automation.validate_metadata_payload(payload)


def test_metadata_temporary_is_removed_when_replace_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    metadata = metadata_path(tmp_path)
    payload = {
        "schema_version": 1,
        "organization_id": "organization-from-identity",
        "project_id": "project-id-1",
        "project_slug": "iac-p0-server-slug",
        "project_name": "iac-p0",
        "domain": "https://app.infisical.com",
        "environments": list(automation.ENVIRONMENTS),
        "paths": list(automation.PATHS),
    }
    monkeypatch.setattr(
        automation.os, "replace", lambda *_args: (_ for _ in ()).throw(OSError())
    )
    with pytest.raises(automation.AutomationError):
        automation.write_metadata(metadata, payload)
    assert list(metadata.parent.glob(".infisical-metadata.*")) == []


def writer_arguments(metadata: Path, path: str, key: str) -> tuple[str, ...]:
    return (
        "--metadata",
        str(metadata),
        "--env",
        "dev",
        "--path",
        path,
        "--key",
        key,
        "--stdin",
    )


def test_writer_placeholder_replacement_clears_marker_comment(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    identity = seed_remote_secret(
        state_path, "dev", "PKR_VAR_rhsm_activation_key", "placeholder"
    )
    seed_remote_secret(state_path, "dev", "PKR_VAR_rhsm_organization", "configured")
    token = SecretCanary(secrets.token_urlsafe(44))
    value = SecretCanary(secrets.token_urlsafe(44))
    env = configurator_environment(environment, token)

    result = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/rhel", "PKR_VAR_rhsm_activation_key"),
        env=env,
        input_value=f"{value}\n",
    )

    assert result.returncode == 0, result.stderr
    state = json.loads(state_path.read_text())
    assert state["secrets"][identity] == digest(value)
    assert state["secret_metadata"][identity] == {
        "placeholder": False,
        "comment": "",
    }
    checked = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata, environments=("dev",), groups=("rhel",), mode="check"
        ),
        env=env,
    )
    assert checked.returncode == 0
    assert "key=PKR_VAR_rhsm_activation_key state=configured" in checked.stdout
    assert_absent(value, result.stdout, result.stderr, checked.stdout, checked.stderr)
    assert_absent_from_files(value, tmp_path, ROOT)


def test_writer_preserves_configured_comment_and_post_adds_no_comment(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    identity = seed_remote_secret(
        state_path, "dev", "PKR_VAR_rhsm_activation_key", "configured"
    )
    state = json.loads(state_path.read_text())
    state["secret_metadata"][identity]["comment"] = "provider-managed comment"
    state_path.write_text(json.dumps(state, separators=(",", ":"), sort_keys=True))
    token = SecretCanary(secrets.token_urlsafe(44))
    update_value = SecretCanary(secrets.token_urlsafe(44))
    create_value = SecretCanary(secrets.token_urlsafe(44))
    env = configurator_environment(environment, token)

    updated = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/rhel", "PKR_VAR_rhsm_activation_key"),
        env=env,
        input_value=f"{update_value}\n",
    )
    created = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/sles", "PKR_VAR_scc_code"),
        env=env,
        input_value=f"{create_value}\n",
    )

    assert updated.returncode == created.returncode == 0
    state = json.loads(state_path.read_text())
    assert state["secret_metadata"][identity]["comment"] == "provider-managed comment"
    created_identity = "dev|/packer/sles|PKR_VAR_scc_code"
    assert state["secret_metadata"][created_identity] == {
        "placeholder": False,
        "comment": "",
    }
    for value in (update_value, create_value):
        assert_absent(
            value, updated.stdout, updated.stderr, created.stdout, created.stderr
        )
        assert_absent_from_files(value, tmp_path, ROOT)


def test_writer_pending_placeholder_update_remains_pending_until_acknowledged(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    identity = seed_remote_secret(
        state_path, "dev", "PKR_VAR_rhsm_activation_key", "placeholder"
    )
    seed_remote_secret(state_path, "dev", "PKR_VAR_rhsm_organization", "configured")
    original_state = json.loads(state_path.read_text())
    original_hash = original_state["secrets"][identity]
    original_state["approval"] = True
    state_path.write_text(
        json.dumps(original_state, separators=(",", ":"), sort_keys=True)
    )
    token = SecretCanary(secrets.token_urlsafe(44))
    value = SecretCanary(secrets.token_urlsafe(44))
    env = configurator_environment(environment, token)

    pending = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/rhel", "PKR_VAR_rhsm_activation_key"),
        env=env,
        input_value=f"{value}\n",
    )
    assert pending.returncode == 3
    state = json.loads(state_path.read_text())
    assert state["secrets"][identity] == original_hash
    assert state["secret_metadata"][identity] == {
        "placeholder": True,
        "comment": automation.PLACEHOLDER_COMMENT,
    }
    assert json.loads(metadata.read_text())["pendingOperations"] == [
        pending_entry("dev", "PKR_VAR_rhsm_activation_key", "update")
    ]
    request_count = len(state["requests"])
    checked_pending = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata, environments=("dev",), groups=("rhel",), mode="check"
        ),
        env=env,
    )
    assert checked_pending.returncode == 3
    assert "state=pending" in checked_pending.stdout
    assert "key=PKR_VAR_rhsm_organization state=configured" in checked_pending.stdout
    assert len(json.loads(state_path.read_text())["requests"]) == request_count + 1

    resolved_state = json.loads(state_path.read_text())
    resolved_state["approval"] = False
    resolved_state["secrets"][identity] = digest(value)
    resolved_state["secret_metadata"][identity] = {
        "placeholder": False,
        "comment": "",
    }
    state_path.write_text(
        json.dumps(resolved_state, separators=(",", ":"), sort_keys=True)
    )
    acknowledged = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata,
            environments=("dev",),
            mode="acknowledge-pending",
            path="/packer/rhel",
            key="PKR_VAR_rhsm_activation_key",
        ),
        env=env,
    )
    configured = invoke(
        CONFIGURE,
        *configure_arguments(
            metadata, environments=("dev",), groups=("rhel",), mode="check"
        ),
        env=env,
    )
    assert acknowledged.returncode == configured.returncode == 0
    assert "state=configured" in configured.stdout
    for output in (
        pending.stdout,
        pending.stderr,
        checked_pending.stdout,
        checked_pending.stderr,
        acknowledged.stdout,
        acknowledged.stderr,
        configured.stdout,
        configured.stderr,
    ):
        assert_absent(value, output)
    assert_absent_from_files(value, tmp_path, ROOT)


def test_writer_allowlist_updates_and_pending_approval(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    token = SecretCanary(secrets.token_urlsafe(40))
    env = {**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)}
    values: list[SecretCanary] = []
    for key, path in automation.KEY_PATHS.items():
        value = SecretCanary(secrets.token_urlsafe(42))
        values.append(value)
        result = invoke(
            WRITE,
            *writer_arguments(metadata, path, key),
            env=env,
            input_value=f"{value}\n",
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout == "Infisical secret was written successfully.\n"
        assert_absent(value, result.stdout, result.stderr)
    update = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/vsphere", "PKR_VAR_vsphere_password"),
        env=env,
        input_value=f"{values[0]}\n",
    )
    assert update.returncode == 0
    state = json.loads(state_path.read_text())
    state["approval"] = True
    state_path.write_text(json.dumps(state))
    pending_value = SecretCanary(secrets.token_urlsafe(42))
    pending = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/hcp", "HCP_CLIENT_SECRET"),
        env=env,
        input_value=f"{pending_value}\n",
    )
    assert pending.returncode == 3
    assert pending.stdout == ""
    assert pending.stderr == "Infisical secret write is pending approval.\n"
    assert json.loads(metadata.read_text())["pendingOperations"] == [
        pending_entry("dev", "HCP_CLIENT_SECRET", "update")
    ]
    argv_log = Path(environment["FAKE_ARGV_LOG"]).read_text()
    for value in [token, pending_value, *values]:
        assert_absent(
            value, argv_log, metadata.read_text(), pending.stdout, pending.stderr
        )
        assert_absent_from_files(value, tmp_path, ROOT)


@pytest.mark.parametrize(
    ("path", "key"),
    [
        ("/packer/windows", "PKR_VAR_vsphere_password"),
        ("/packer/vsphere", "PKR_VAR_build_password"),
        ("/packer/rhel", "SSH_PUBLIC_KEY"),
    ],
)
def test_writer_rejects_key_path_mismatches(
    fake_provider: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    path: str,
    key: str,
) -> None:
    environment, state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    token = SecretCanary(secrets.token_urlsafe(40))
    value = SecretCanary(secrets.token_urlsafe(42))
    result = invoke(
        WRITE,
        *writer_arguments(metadata, path, key),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
        input_value=f"{value}\n",
    )
    assert result.returncode == 2
    assert json.loads(state_path.read_text())["requests"] == []
    assert_absent(value, result.stdout, result.stderr)


def runtime_environment(
    environment: dict[str, str],
    tmp_path: Path,
    domain: str = "https://app.infisical.com",
) -> tuple[dict[str, str], SecretCanary, SecretCanary, SecretCanary, Path]:
    client_secret = SecretCanary(secrets.token_urlsafe(44))
    access_token = SecretCanary(secrets.token_urlsafe(44))
    fetched_secret = SecretCanary(secrets.token_urlsafe(44))
    record = tmp_path / "target-record.json"
    runtime = {
        **environment,
        "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID": "runtime-client-id",
        "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET": client_secret,
        "INFISICAL_TEST_ACCESS_TOKEN": access_token,
        "INFISICAL_TEST_FETCHED_SECRET": fetched_secret,
        "INFISICAL_TEST_EXPECTED_DOMAIN": domain,
        "INFISICAL_API_URL": "http://hostile.example.test/api",
        "INFISICAL_DOMAIN": "https://hostile.example.test",
        "INFISICAL_ORGANIZATION_ID": "configurator-only",
        "INFISICAL_CONFIGURATOR_TOKEN": "configurator-only",
        "TARGET_RECORD": str(record),
        "TARGET_EXIT": "17",
    }
    return runtime, client_secret, access_token, fetched_secret, record


def local_fallback_environment(
    environment: dict[str, str], tmp_path: Path
) -> tuple[dict[str, str], Path]:
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    fallback = home / ".config/packer/vsphere.env"
    fallback.parent.mkdir(parents=True, mode=0o700)
    fallback.parent.parent.chmod(0o700)
    runtime = {**environment, "HOME": str(home)}
    for name in automation.RUNTIME_AUTH_VARIABLES:
        runtime.pop(name, None)
    return runtime, fallback


def write_local_fallback(path: Path, payload: bytes) -> None:
    path.write_bytes(payload)
    path.chmod(0o600)


def local_run_arguments(target: Path) -> tuple[str, ...]:
    return (
        "--metadata",
        "/not-used-with-local-fallback.json",
        "--env",
        "dev",
        "--path",
        "/packer/vsphere",
        "--",
        str(target),
    )


def test_runtime_local_fallback_preserves_raw_values_and_sanitizes_environment(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, _target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    values = {
        "PKR_VAR_vsphere_username": SecretCanary("admin user#raw"),
        "PKR_VAR_vsphere_password": SecretCanary("pa=ss # $(not-run) \\ 'raw' \"raw\""),
        "PKR_VAR_communicator_proxy_username": SecretCanary("proxy=user"),
        "PKR_VAR_communicator_proxy_password": SecretCanary("proxy # password=raw"),
    }
    write_local_fallback(
        fallback,
        (
            "# Local vSphere credentials\n\n"
            + "\n".join(f"{key}={value}" for key, value in values.items())
            + "\n"
        ).encode(),
    )
    verifier = tmp_path / "local-target"
    verifier.write_text(
        "#!/usr/bin/env python3\n"
        "import hashlib, json, os\n"
        "names = json.loads(os.environ['EXPECTED_LOCAL_NAMES'])\n"
        "assert not any(name.startswith('INFISICAL_') for name in os.environ)\n"
        "assert all(hashlib.sha256(os.environ[name].encode()).hexdigest() == "
        "os.environ['EXPECTED_HASH_' + name] for name in names)\n"
    )
    verifier.chmod(0o700)
    runtime["EXPECTED_LOCAL_NAMES"] = json.dumps(list(values))
    runtime.update(
        {f"EXPECTED_HASH_{key}": digest(value) for key, value in values.items()}
    )

    result = invoke(RUN, *local_run_arguments(verifier), env=runtime)

    assert result.returncode == 0, result.stderr
    assert result.stdout == result.stderr == ""
    assert not Path(environment["FAKE_ARGV_LOG"]).exists()
    for value in values.values():
        assert_absent(value, result.stdout, result.stderr)


def test_runtime_infisical_auth_takes_precedence_over_local_fallback(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    runtime, _client_secret, _access_token, _fetched_secret, record = (
        runtime_environment(environment, tmp_path)
    )
    runtime, fallback = local_fallback_environment(runtime, tmp_path)
    runtime.update(
        {
            "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID": "runtime-client-id",
            "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET": "runtime-client-secret",
            "INFISICAL_TEST_ACCESS_TOKEN": "runtime-access-token",
            "INFISICAL_TEST_FETCHED_SECRET": "provider-value",
            "INFISICAL_TEST_EXPECTED_DOMAIN": "https://app.infisical.com",
            "TARGET_RECORD": str(record),
            "TARGET_EXIT": "17",
        }
    )
    write_local_fallback(
        fallback,
        b"PKR_VAR_vsphere_username=PACKER_INVALID_PLACEHOLDER_V1_LOCAL\n"
        b"PKR_VAR_vsphere_password=PACKER_INVALID_PLACEHOLDER_V1_LOCAL\n",
    )

    result = invoke(
        RUN,
        "--metadata",
        str(metadata),
        "--env",
        "dev",
        "--path",
        "/packer/vsphere",
        "--",
        str(target),
        env=runtime,
    )

    assert result.returncode == 17, result.stderr
    assert record.exists()
    assert Path(environment["FAKE_ARGV_LOG"]).exists()


def test_runtime_configured_failing_auth_never_uses_local_fallback(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    write_local_fallback(
        fallback,
        b"PKR_VAR_vsphere_username=local-user\nPKR_VAR_vsphere_password=local-password\n",
    )
    runtime["INFISICAL_TOKEN"] = ""
    record = tmp_path / "must-not-run.json"
    runtime["TARGET_RECORD"] = str(record)

    result = invoke(
        RUN,
        "--metadata",
        str(metadata),
        "--env",
        "dev",
        "--path",
        "/packer/vsphere",
        "--",
        str(target),
        env=runtime,
    )

    assert result.returncode == 1
    assert "runtime Universal Auth credentials are required" in result.stderr
    assert not record.exists()


def test_runtime_local_fallback_absent_file_fails_closed(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)

    result = invoke(RUN, *local_run_arguments(target), env=runtime)

    assert result.returncode == 1
    assert str(fallback) in result.stderr
    assert "does not exist" in result.stderr


def test_runtime_local_rhel_fallback_absent_file_fails_closed(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)

    result = invoke(
        RUN,
        "--metadata",
        "/not-used.json",
        "--env",
        "dev",
        "--path",
        "/packer/rhel",
        "--",
        str(target),
        env=runtime,
    )

    assert result.returncode == 1
    assert str(fallback.with_name("rhel.env")) in result.stderr
    assert "does not exist" in result.stderr


def test_runtime_local_fallback_merges_vsphere_and_rhel_and_strips_ambient_secrets(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, _target = fake_provider
    runtime, vsphere = local_fallback_environment(environment, tmp_path)
    rhel = vsphere.with_name("rhel.env")
    values = {
        "PKR_VAR_vsphere_username": SecretCanary("local user"),
        "PKR_VAR_vsphere_password": SecretCanary("local # password=value"),
        "PKR_VAR_rhsm_activation_key": SecretCanary("activation # key=value"),
        "PKR_VAR_rhsm_organization": SecretCanary("organization = raw"),
    }
    write_local_fallback(
        vsphere,
        (
            f"PKR_VAR_vsphere_username={values['PKR_VAR_vsphere_username']}\n"
            f"PKR_VAR_vsphere_password={values['PKR_VAR_vsphere_password']}\n"
        ).encode(),
    )
    write_local_fallback(
        rhel,
        (
            f"PKR_VAR_rhsm_activation_key={values['PKR_VAR_rhsm_activation_key']}\n"
            f"PKR_VAR_rhsm_organization={values['PKR_VAR_rhsm_organization']}\n"
        ).encode(),
    )
    verifier = tmp_path / "combined-target"
    verifier.write_text(
        "#!/usr/bin/env python3\n"
        "import hashlib,json,os\n"
        "expected=json.loads(os.environ['EXPECTED_LOCAL_NAMES'])\n"
        "assert not any(k.startswith('INFISICAL_') for k in os.environ)\n"
        "assert 'PKR_VAR_scc_code' not in os.environ\n"
        "assert set(k for k in os.environ if k.startswith('PKR_VAR_') and "
        "k in expected) == set(expected)\n"
        "assert all(hashlib.sha256(os.environ[k].encode()).hexdigest() == "
        "os.environ['EXPECTED_HASH_' + k] for k in expected)\n"
    )
    verifier.chmod(0o700)
    runtime["PKR_VAR_scc_code"] = "ambient-must-be-stripped"
    runtime["EXPECTED_LOCAL_NAMES"] = json.dumps(list(values))
    runtime.update(
        {f"EXPECTED_HASH_{key}": digest(value) for key, value in values.items()}
    )

    result = invoke(
        RUN,
        "--metadata",
        "/not-used.json",
        "--env",
        "dev",
        "--path",
        "/packer/vsphere",
        "--path",
        "/packer/rhel",
        "--",
        str(verifier),
        env=runtime,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout == result.stderr == ""


@pytest.mark.parametrize("path", ["/packer/windows", "/packer/sles", "/packer/hcp"])
def test_runtime_unsupported_local_path_fails_before_any_file_access(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path, path: str
) -> None:
    environment, _state_path, target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    fallback.parent.chmod(0)
    try:
        result = invoke(
            RUN,
            "--metadata",
            "/not-used.json",
            "--env",
            "dev",
            "--path",
            path,
            "--",
            str(target),
            env=runtime,
        )
    finally:
        fallback.parent.chmod(0o700)

    assert result.returncode == 1
    assert "required for the selected path" in result.stderr
    assert str(fallback) not in result.stderr


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b"PKR_VAR_rhsm_activation_key=key\n", "missing required key"),
        (
            b"PKR_VAR_rhsm_activation_key=key\nPKR_VAR_rhsm_organization=org\nUNKNOWN=value\n",
            "unapproved key UNKNOWN",
        ),
        (
            b"PKR_VAR_rhsm_activation_key=key\nPKR_VAR_rhsm_activation_key=again\nPKR_VAR_rhsm_organization=org\n",
            "duplicate key",
        ),
        (
            b"PKR_VAR_rhsm_activation_key=key\tbad\nPKR_VAR_rhsm_organization=org\n",
            "control characters",
        ),
        (
            b"PKR_VAR_rhsm_activation_key=PACKER_INVALID_PLACEHOLDER_V1_LOCAL\nPKR_VAR_rhsm_organization=org\n",
            "placeholder is blocked",
        ),
    ],
)
def test_runtime_rhel_fallback_rejects_invalid_content(
    fake_provider: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    payload: bytes,
    message: str,
) -> None:
    environment, _state_path, target = fake_provider
    runtime, vsphere = local_fallback_environment(environment, tmp_path)
    rhel = vsphere.with_name("rhel.env")
    write_local_fallback(rhel, payload)

    result = invoke(
        RUN,
        "--metadata",
        "/not-used.json",
        "--env",
        "dev",
        "--path",
        "/packer/rhel",
        "--",
        str(target),
        env=runtime,
    )

    assert result.returncode == 1
    assert message in result.stderr


@pytest.mark.parametrize("unsafe", ["mode", "symlink", "hardlink", "parent"])
def test_runtime_rhel_fallback_rejects_unsafe_file_and_parent(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path, unsafe: str
) -> None:
    environment, _state_path, target = fake_provider
    runtime, vsphere = local_fallback_environment(environment, tmp_path)
    rhel = vsphere.with_name("rhel.env")
    payload = (
        b"PKR_VAR_rhsm_activation_key=key\nPKR_VAR_rhsm_organization=organization\n"
    )
    if unsafe == "symlink":
        source = tmp_path / "rhel-source.env"
        write_local_fallback(source, payload)
        rhel.symlink_to(source)
    else:
        write_local_fallback(rhel, payload)
        if unsafe == "mode":
            rhel.chmod(0o640)
        elif unsafe == "hardlink":
            os.link(rhel, tmp_path / "rhel-hardlink.env")
        else:
            rhel.parent.chmod(0o720)

    result = invoke(
        RUN,
        "--metadata",
        "/not-used.json",
        "--env",
        "dev",
        "--path",
        "/packer/rhel",
        "--",
        str(target),
        env=runtime,
    )

    assert result.returncode == 1
    assert not Path(runtime.get("TARGET_RECORD", "must-not-exist")).exists()


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (
            b"PKR_VAR_vsphere_username=user\nPKR_VAR_vsphere_password=pass\nUNKNOWN_KEY=value\n",
            "unapproved key UNKNOWN_KEY",
        ),
        (
            b"PKR_VAR_vsphere_username=user\nPKR_VAR_vsphere_username=again\nPKR_VAR_vsphere_password=pass\n",
            "duplicate key PKR_VAR_vsphere_username",
        ),
        (
            b"PKR_VAR_vsphere_username\nPKR_VAR_vsphere_password=pass\n",
            "malformed line",
        ),
        (
            b"PKR_VAR_vsphere_username=user\rPKR_VAR_vsphere_password=pass\n",
            "control characters",
        ),
        (
            b"PKR_VAR_vsphere_username=user\x00bad\nPKR_VAR_vsphere_password=pass\n",
            "control characters",
        ),
        (b"\xff\xfe", "not valid UTF-8"),
        (
            b"PKR_VAR_vsphere_username=PACKER_INVALID_PLACEHOLDER_V1_LOCAL\nPKR_VAR_vsphere_password=pass\n",
            "placeholder is blocked",
        ),
        (
            b"PKR_VAR_vsphere_username=user\n",
            "missing required key PKR_VAR_vsphere_password",
        ),
    ],
)
def test_runtime_local_fallback_rejects_invalid_content(
    fake_provider: tuple[dict[str, str], Path, Path],
    tmp_path: Path,
    payload: bytes,
    message: str,
) -> None:
    environment, _state_path, target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    write_local_fallback(fallback, payload)

    result = invoke(RUN, *local_run_arguments(target), env=runtime)

    assert result.returncode == 1
    assert message in result.stderr
    assert result.stdout == ""


def test_runtime_local_fallback_rejects_oversize_content(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    write_local_fallback(fallback, b"x" * (automation.MAX_LOCAL_SECRET_FILE + 1))

    result = invoke(RUN, *local_run_arguments(target), env=runtime)

    assert result.returncode == 1
    assert "exceeds the safety limit" in result.stderr


def test_runtime_local_fallback_rejects_wrong_mode(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    write_local_fallback(
        fallback,
        b"PKR_VAR_vsphere_username=user\nPKR_VAR_vsphere_password=pass\n",
    )
    fallback.chmod(0o640)

    result = invoke(RUN, *local_run_arguments(target), env=runtime)

    assert result.returncode == 1
    assert "mode 0600" in result.stderr


def test_runtime_local_fallback_rejects_writable_parent(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    write_local_fallback(
        fallback,
        b"PKR_VAR_vsphere_username=user\nPKR_VAR_vsphere_password=pass\n",
    )
    fallback.parent.chmod(0o720)

    result = invoke(RUN, *local_run_arguments(target), env=runtime)

    assert result.returncode == 1
    assert "parent has unsafe ownership or permissions" in result.stderr


def test_local_fallback_file_validation_rejects_other_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fallback = tmp_path / "vsphere.env"
    write_local_fallback(fallback, b"safe")
    info = fallback.stat()
    monkeypatch.setattr(automation.os, "geteuid", lambda: info.st_uid + 1)

    with pytest.raises(automation.AutomationError, match="user-owned"):
        automation.validate_local_secret_file(info, fallback)


def test_runtime_local_fallback_rejects_file_symlink(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    source = tmp_path / "source.env"
    write_local_fallback(
        source,
        b"PKR_VAR_vsphere_username=user\nPKR_VAR_vsphere_password=pass\n",
    )
    fallback.symlink_to(source)

    result = invoke(RUN, *local_run_arguments(target), env=runtime)

    assert result.returncode == 1
    assert "file is unsafe" in result.stderr


def test_runtime_local_fallback_rejects_parent_symlink(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    fallback.parent.rmdir()
    real_parent = tmp_path / "real-packer"
    real_parent.mkdir(mode=0o700)
    fallback.parent.symlink_to(real_parent, target_is_directory=True)
    write_local_fallback(
        real_parent / "vsphere.env",
        b"PKR_VAR_vsphere_username=user\nPKR_VAR_vsphere_password=pass\n",
    )

    result = invoke(RUN, *local_run_arguments(target), env=runtime)

    assert result.returncode == 1
    assert "parent is missing or unsafe" in result.stderr


def test_runtime_local_fallback_rejects_hardlink(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    runtime, fallback = local_fallback_environment(environment, tmp_path)
    write_local_fallback(
        fallback,
        b"PKR_VAR_vsphere_username=user\nPKR_VAR_vsphere_password=pass\n",
    )
    os.link(fallback, tmp_path / "second-link.env")

    result = invoke(RUN, *local_run_arguments(target), env=runtime)

    assert result.returncode == 1
    assert "not hard-linked" in result.stderr


def test_runtime_blocks_placeholder_before_target_exec(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    runtime, client_secret, access_token, _fetched_secret, record = runtime_environment(
        environment, tmp_path
    )
    placeholder = SecretCanary(
        automation.dummy_secret_value("PKR_VAR_rhsm_organization")
    )
    runtime["INFISICAL_TEST_FETCHED_SECRET"] = placeholder

    result = invoke(
        RUN,
        "--metadata",
        str(metadata),
        "--env",
        "dev",
        "--path",
        "/packer/rhel",
        "--",
        str(target),
        env=runtime,
        xtrace=True,
    )

    assert result.returncode == 1
    assert not record.exists()
    assert result.stdout == ""
    assert "placeholder secrets are blocked for env=dev" in result.stderr
    assert "key=PKR_VAR_rhsm_organization path=/packer/rhel" in result.stderr
    for value in (placeholder, client_secret, access_token):
        assert_absent(value, result.stdout, result.stderr)
        assert_absent_from_files(value, tmp_path, ROOT)


def test_runtime_true_exec_exit_and_sanitized_target_environment(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    metadata = metadata_path(tmp_path)
    domain = "https://infisical.example.test"
    write_metadata(metadata, domain)
    runtime, client_secret, access_token, fetched_secret, record = runtime_environment(
        environment, tmp_path, domain
    )
    result = invoke(
        RUN,
        "--metadata",
        str(metadata),
        "--env",
        "prod",
        "--path",
        "/packer/vsphere",
        "--path",
        "/packer/hcp",
        "--path",
        "/packer/rhel",
        "--",
        str(target),
        env=runtime,
    )
    assert result.returncode == 17
    assert result.stdout == result.stderr == ""
    target_state = json.loads(record.read_text())
    assert target_state == {
        "required": [
            "PKR_VAR_vsphere_username",
            "PKR_VAR_rhsm_organization",
            "HCP_PROJECT_ID",
        ],
        "forbidden": [],
    }
    argv_log = Path(environment["FAKE_ARGV_LOG"]).read_text()
    for value in (client_secret, access_token, fetched_secret):
        assert_absent(
            value,
            result.stdout,
            result.stderr,
            argv_log,
            metadata.read_text(),
            record.read_text(),
        )
        assert_absent_from_files(value, tmp_path, ROOT)


def test_runtime_signal_is_target_signal(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, _target = fake_provider
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    runtime, _client_secret, _access_token, _fetched_secret, _record = (
        runtime_environment(environment, tmp_path)
    )
    result = invoke(
        RUN,
        "--metadata",
        str(metadata),
        "--env",
        "dev",
        "--path",
        "/packer/vsphere",
        "--",
        sys.executable,
        "-c",
        "import os,signal; os.kill(os.getpid(), signal.SIGTERM)",
        env=runtime,
    )
    assert result.returncode == -signal.SIGTERM


def test_runtime_rejects_malformed_export(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, _target = fake_provider
    malformed = Path(environment["PATH"].split(":", 1)[0]) / "infisical"
    malformed.write_text(
        "#!/usr/bin/env bash\nif [[ $1 == login ]]; then printf '%s\\n' \"$INFISICAL_TEST_ACCESS_TOKEN\"; else printf 'invalid'; fi\n"
    )
    malformed.chmod(0o700)
    metadata = metadata_path(tmp_path)
    write_metadata(metadata)
    runtime, client_secret, access_token, _fetched_secret, _record = (
        runtime_environment(environment, tmp_path)
    )
    runtime, fallback = local_fallback_environment(runtime, tmp_path)
    runtime["INFISICAL_UNIVERSAL_AUTH_CLIENT_ID"] = "runtime-client-id"
    runtime["INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET"] = client_secret
    write_local_fallback(
        fallback,
        b"PKR_VAR_vsphere_username=local-user\nPKR_VAR_vsphere_password=local-password\n",
    )
    result = invoke(
        RUN,
        "--metadata",
        str(metadata),
        "--env",
        "dev",
        "--path",
        "/packer/vsphere",
        "--",
        "true",
        env=runtime,
    )
    assert result.returncode != 0
    assert "malformed JSON" in result.stderr
    assert_absent(client_secret, result.stdout, result.stderr)
    assert_absent(access_token, result.stdout, result.stderr)


def test_inherited_xtrace_never_discloses_credentials_or_values(
    fake_provider: tuple[dict[str, str], Path, Path], tmp_path: Path
) -> None:
    environment, _state_path, target = fake_provider
    token = SecretCanary(secrets.token_urlsafe(44))
    writer_value = SecretCanary(secrets.token_urlsafe(44))
    metadata = metadata_path(tmp_path)
    bootstrap_result = invoke(
        BOOTSTRAP,
        "--project",
        "iac-p0",
        "--metadata",
        str(metadata),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
        xtrace=True,
    )
    assert bootstrap_result.returncode == 0, bootstrap_result.stderr
    write_result = invoke(
        WRITE,
        *writer_arguments(metadata, "/packer/vsphere", "PKR_VAR_vsphere_password"),
        env={**environment, "INFISICAL_TOKEN": token, "FAKE_TOKEN_HASH": digest(token)},
        input_value=f"{writer_value}\n",
        xtrace=True,
    )
    assert write_result.returncode == 0, write_result.stderr
    runtime, client_secret, access_token, fetched_secret, _record = runtime_environment(
        environment, tmp_path
    )
    run_result = invoke(
        RUN,
        "--metadata",
        str(metadata),
        "--env",
        "dev",
        "--path",
        "/packer/vsphere",
        "--",
        str(target),
        env=runtime,
        xtrace=True,
    )
    assert run_result.returncode == 17
    combined = (
        f"{bootstrap_result.stdout}{bootstrap_result.stderr}"
        f"{write_result.stdout}{write_result.stderr}"
        f"{run_result.stdout}{run_result.stderr}"
    )
    for value in (token, writer_value, client_secret, access_token, fetched_secret):
        assert_absent(value, combined)
        assert_absent_from_files(value, tmp_path, ROOT)
