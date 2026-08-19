from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build.sh"


def invoke(
    *arguments: str,
    input_text: str | None = None,
    build: Path = BUILD,
    cwd: Path = ROOT,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(build), *arguments],
        cwd=cwd,
        env=env,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("arguments", "accepted", "rejected"),
    [
        (
            ("--os", "Linux", "--dist", "invalid"),
            "Selected OS",
            "Unsupported distribution",
        ),
        (
            ("--os", "Linux", "--dist", "Debian", "--version", "invalid"),
            "Selected distribution",
            "Unsupported version",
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
                "invalid",
            ),
            "Selected version",
            "Unsupported edition",
        ),
    ],
)
def test_exact_cli_selections_advance_to_the_next_validation(
    arguments: tuple[str, ...], accepted: str, rejected: str
) -> None:
    result = invoke(*arguments)

    assert result.returncode == 1
    assert accepted in result.stdout
    assert rejected in result.stdout


@pytest.mark.parametrize(
    ("arguments", "rejection", "not_selected"),
    [
        (("--os", "Linux Windows"), "Unsupported OS", "Selected OS"),
        (
            ("--os", "Linux", "--dist", "AlmaLinux OS CentOS Stream"),
            "Unsupported distribution",
            "Selected distribution",
        ),
        (
            ("--os", "Linux", "--dist", "Debian", "--version", "13 12"),
            "Unsupported version",
            "Selected version",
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
                "Standard Datacenter",
            ),
            "Unsupported edition",
            "Selected edition",
        ),
    ],
)
def test_concatenated_cli_selections_are_rejected(
    arguments: tuple[str, ...], rejection: str, not_selected: str
) -> None:
    result = invoke(*arguments)

    assert result.returncode == 1
    assert rejection in result.stdout
    assert not_selected not in result.stdout


def test_os_menu_preserves_output_records_with_spaces_and_globs(tmp_path: Path) -> None:
    project = json.loads((ROOT / "project.json").read_text())
    project["os"].append({"name": "Test OS *"})
    project_path = tmp_path / "project.json"
    project_path.write_text(json.dumps(project))

    result = invoke("--json", str(project_path), input_text="q\n")

    assert result.returncode == 0
    assert re.search(r"^3: Test OS \*$", result.stdout, re.MULTILINE)


def test_distribution_menu_preserves_sorted_glob_record(tmp_path: Path) -> None:
    project = json.loads((ROOT / "project.json").read_text())
    linux = next(item for item in project["os"] if item["name"] == "Linux")
    glob_distribution = dict(linux["distributions"][0])
    glob_distribution["description"] = "*"
    linux["distributions"].append(glob_distribution)
    project_path = tmp_path / "project.json"
    project_path.write_text(json.dumps(project))

    result = invoke("--json", str(project_path), "--os", "Linux", input_text="q\n")

    assert result.returncode == 0
    assert re.search(r"^1: \*$", result.stdout, re.MULTILINE)
    assert not re.search(r"^\d+: build\.sh$", result.stdout, re.MULTILINE)


def test_cli_values_are_not_interpreted_as_printf_formats() -> None:
    result = invoke("--os", "%s%n")

    assert result.returncode == 1
    assert "Unsupported OS" in result.stdout
    assert "%s%n" in result.stdout


def test_title_padding_uses_project_and_branch_lengths() -> None:
    result = invoke(input_text="q\n")
    project = json.loads((ROOT / "project.json").read_text())["project"]
    branch = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    title = f"{project['name']} {project['version']} (Branch: {branch})"
    padding = abs(int((80 - len(title)) / 2))

    assert f"\x1b[34m{' ' * padding}{title}\x1b[0m\n" in result.stdout


def test_ubuntu_version_is_transformed_for_the_build_path() -> None:
    result = invoke(
        "--os",
        "Linux",
        "--dist",
        "Ubuntu Server",
        "--version",
        "24.04",
        input_text="q\n",
    )

    assert result.returncode == 0
    assert "Build a Ubuntu Server 24-04-LTS virtual machine image" in result.stdout


@pytest.fixture
def isolated_build(tmp_path: Path) -> tuple[Path, Path, dict[str, str]]:
    checkout = tmp_path / "checkout with glob [x]"
    checkout.mkdir()
    build = checkout / "build.sh"
    shutil.copy2(BUILD, build)
    shutil.copy2(ROOT / "project.json", checkout / "project.json")

    config = checkout / "config"
    config.mkdir()
    (config / "build.pkrvars.hcl").write_text('build_username = "builder"\n')

    for relative in (
        "linux/ubuntu/24-04-lts",
        "linux/debian/11",
        "linux/rhel/9",
        "linux/photon/5",
        "linux/sles/15",
        "windows/server/2025",
    ):
        (checkout / "builds" / relative).mkdir(parents=True)

    scripts = checkout / "scripts"
    scripts.mkdir()
    argv_log = checkout / "packer-argv.jsonl"
    fake_run = scripts / "packer-run"
    fake_run.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib, sys\n"
        "with pathlib.Path(os.environ['PACKER_ARGV_LOG']).open('a') as stream:\n"
        "    stream.write(json.dumps(sys.argv[1:]) + '\\n')\n"
    )
    fake_run.chmod(0o755)
    environment = {**os.environ, "PACKER_ARGV_LOG": str(argv_log)}
    return build, argv_log, environment


def captured_build_argv(argv_log: Path) -> list[str]:
    calls = [json.loads(line) for line in argv_log.read_text().splitlines()]
    assert len(calls) == 2
    assert calls[0][0:2] == ["--", "init"]
    return calls[1]


def test_debian_11_is_rejected_before_packer_init(
    isolated_build: tuple[Path, Path, dict[str, str]],
) -> None:
    build, argv_log, environment = isolated_build
    checkout = build.parent

    result = invoke(
        "--os",
        "Linux",
        "--dist",
        "Debian",
        "--version",
        "11",
        "--auto-continue",
        build=build,
        cwd=checkout,
        env=environment,
    )

    assert result.returncode == 1
    assert "Debian 11 builds are blocked" in result.stdout
    assert "cloud-init >= 21.3" in result.stdout
    assert not argv_log.exists()


@pytest.mark.parametrize(
    ("distribution", "version", "build_path", "optional_files"),
    [
        (
            "Ubuntu Server",
            "24.04",
            "linux/ubuntu/24-04-lts",
            ["linux-storage.pkrvars.hcl"],
        ),
        (
            "Red Hat Enterprise Linux",
            "9",
            "linux/rhel/9",
            ["linux-storage.pkrvars.hcl", "rhsm.pkrvars.hcl"],
        ),
        ("VMware Photon OS", "5", "linux/photon/5", []),
        ("SUSE Linux Enterprise Server", "15", "linux/sles/15", ["scc.pkrvars.hcl"]),
    ],
)
def test_linux_build_argv_includes_only_applicable_var_files(
    isolated_build: tuple[Path, Path, dict[str, str]],
    distribution: str,
    version: str,
    build_path: str,
    optional_files: list[str],
) -> None:
    build, argv_log, environment = isolated_build
    checkout = build.parent

    result = invoke(
        "--os",
        "Linux",
        "--dist",
        distribution,
        "--version",
        version,
        "--auto-continue",
        "--debug",
        build=build,
        cwd=checkout,
        env=environment,
        input_text="q\n",
    )

    assert result.returncode == 0, result.stderr
    argv = captured_build_argv(argv_log)
    config = checkout / "config"
    common_files = [
        "vsphere.pkrvars.hcl",
        "build.pkrvars.hcl",
        "ansible.pkrvars.hcl",
        "proxy.pkrvars.hcl",
        "common.pkrvars.hcl",
        "network.pkrvars.hcl",
    ]
    if distribution == "SUSE Linux Enterprise Server":
        common_files = [
            "vsphere.pkrvars.hcl",
            "build.pkrvars.hcl",
            "ansible.pkrvars.hcl",
            "network.pkrvars.hcl",
            "proxy.pkrvars.hcl",
            "common.pkrvars.hcl",
        ]
    generated = build_path.replace("/", "-") + ".pkrvars.hcl"
    expected_files = [*common_files, *optional_files, generated]
    assert argv == [
        "--",
        "build",
        "-force",
        "-on-error=ask",
        "-debug",
        *(f"-var-file={config / name}" for name in expected_files),
        f"{checkout / 'builds' / build_path}/",
    ]


def test_windows_build_argv_preserves_only_target_and_var_files(
    isolated_build: tuple[Path, Path, dict[str, str]],
) -> None:
    build, argv_log, environment = isolated_build
    checkout = build.parent

    result = invoke(
        "--os",
        "Windows",
        "--dist",
        "Windows Server",
        "--version",
        "2025",
        "--edition",
        "Standard",
        "--auto-continue",
        build=build,
        cwd=checkout,
        env=environment,
        input_text="q\n",
    )

    assert result.returncode == 0, result.stderr
    config = checkout / "config"
    argv = captured_build_argv(argv_log)
    assert argv == [
        "--",
        "build",
        "-force",
        "-on-error=ask",
        "--only=vsphere-iso.windows-server-standard-dexp,vsphere-iso.windows-server-standard-core",
        *(
            f"-var-file={config / name}"
            for name in (
                "vsphere.pkrvars.hcl",
                "build.pkrvars.hcl",
                "ansible.pkrvars.hcl",
                "proxy.pkrvars.hcl",
                "common.pkrvars.hcl",
                "windows-server-2025.pkrvars.hcl",
            )
        ),
        f"{checkout / 'builds/windows/server/2025'}/",
    ]
