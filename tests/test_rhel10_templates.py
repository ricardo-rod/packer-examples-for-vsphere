from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RHEL_ROOT = ROOT / "builds/linux/rhel/10"
PACKER = shutil.which("packer")
CONFIGURATOR_PATH = ROOT / "scripts/lib/packer_profile_configurator.py"
VAR_FILE_EXAMPLES = (
    ROOT / "builds/vsphere.pkrvars.hcl.example",
    ROOT / "builds/build.pkrvars.hcl.example",
    ROOT / "builds/ansible.pkrvars.hcl.example",
    ROOT / "builds/proxy.pkrvars.hcl.example",
    ROOT / "builds/common.pkrvars.hcl.example",
    ROOT / "builds/network.pkrvars.hcl.example",
    ROOT / "builds/linux-storage.pkrvars.hcl.example",
    ROOT / "builds/rhsm.pkrvars.hcl.example",
    RHEL_ROOT / "linux-rhel.pkrvars.hcl.example",
)

spec = importlib.util.spec_from_file_location(
    "rhel_template_storage_validator", CONFIGURATOR_PATH
)
assert spec is not None and spec.loader is not None
configurator = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = configurator
spec.loader.exec_module(configurator)

pytestmark = pytest.mark.skipif(PACKER is None, reason="Packer is not installed")


def run_packer(
    arguments: list[str], *, input_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [PACKER, *arguments],
        cwd=ROOT,
        env={
            **os.environ,
            "PKR_VAR_packer_run_id": "test-run",
            "PKR_VAR_packer_build_timestamp": "20260818T000000Z",
        },
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )


def console_var_files(tmp_path: Path, overrides: str = "") -> list[str]:
    arguments: list[str] = []
    for index, source in enumerate(VAR_FILE_EXAMPLES):
        target = tmp_path / f"{index:02d}.pkrvars.hcl"
        content = source.read_text()
        if overrides and index == len(VAR_FILE_EXAMPLES) - 1:
            content += f"\n{overrides}"
        target.write_text(content)
        arguments.append(f"-var-file={target}")
    return arguments


def combined_rhel_config(tmp_path: Path) -> Path:
    config = tmp_path / "rhel.pkr.hcl"
    config.write_text(
        "\n".join(path.read_text() for path in sorted(RHEL_ROOT.glob("*.pkr.hcl")))
    )
    data = tmp_path / "data"
    if not data.exists():
        data.symlink_to(RHEL_ROOT / "data", target_is_directory=True)
    return config


def evaluate_rhel_local(tmp_path: Path, expression: str, overrides: str = "") -> str:
    result = run_packer(
        [
            "console",
            "-use-sequential-evaluation",
            *console_var_files(tmp_path, overrides),
            str(combined_rhel_config(tmp_path)),
        ],
        input_text=f"{expression}\n",
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout.rstrip("\n")


def render_template(
    tmp_path: Path, template: Path, variables: dict[str, object]
) -> str:
    wrapper = tmp_path / "render.pkr.hcl"
    wrapper.write_text(
        "locals {\n"
        f"  rendered = templatefile({json.dumps(str(template))}, "
        f"{json.dumps(variables)})\n"
        "}\n"
    )
    result = run_packer(["console", str(wrapper)], input_text="local.rendered\n")
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def storage_values(fixture: str) -> dict[str, object]:
    return configurator.validate_storage_hcl(
        (ROOT / "tests/storage" / fixture).read_text()
    )


def test_boot_commands_have_delimiter_exclusive_network_modes_and_ctrl_x(
    tmp_path: Path,
) -> None:
    dhcp = evaluate_rhel_local(tmp_path, "local.boot_command_append")
    assert dhcp == (
        " text ip=dhcp rd.neednet=1 inst.ks=http://{{ .HTTPIP }}:{{ .HTTPPort }}/ks.cfg"
    )
    assert "ip=::" not in dhcp

    static = evaluate_rhel_local(
        tmp_path,
        "local.boot_command_append",
        'vm_ip_address = "192.0.2.10"\n'
        "vm_ip_netmask = 24\n"
        'vm_ip_gateway = "192.0.2.1"\n',
    )
    assert static == (
        " text ip=192.0.2.10::192.0.2.1:24:hostname:ens192:none "
        "rd.neednet=1 inst.ks=http://{{ .HTTPIP }}:{{ .HTTPPort }}/ks.cfg"
    )
    assert "ip=dhcp" not in static

    dhcp_network = render_template(
        tmp_path,
        RHEL_ROOT / "data/network.pkrtpl.hcl",
        {
            "device": "ens192",
            "ip": None,
            "netmask": None,
            "gateway": None,
            "dns": [],
        },
    )
    assert dhcp_network.strip() == "network --device=ens192 --bootproto=dhcp"
    static_network = render_template(
        tmp_path,
        RHEL_ROOT / "data/network.pkrtpl.hcl",
        {
            "device": "ens192",
            "ip": "192.0.2.10",
            "netmask": 24,
            "gateway": "192.0.2.1",
            "dns": ["192.0.2.53"],
        },
    )
    assert "--bootproto=static" in static_network
    assert "--bootproto=dhcp" not in static_network

    source = (RHEL_ROOT / "linux-rhel.pkr.hcl").read_text()
    assert '"<wait><leftCtrlOn>x<leftCtrlOff>"' in source
    assert "<enter><wait><leftCtrlOn>x" not in source


def test_rhel_10_2_boot_wait_is_explicit_and_ip_wait_is_unchanged() -> None:
    image = (RHEL_ROOT / "linux-rhel.pkrvars.hcl.example").read_text()
    common = (ROOT / "builds/common.pkrvars.hcl.example").read_text()
    assert 'vm_boot_wait = "10s"' in image
    assert 'common_ip_wait_timeout   = "20m"' in common


@pytest.mark.parametrize(
    ("fixture", "use_swap", "expected_swap"),
    [
        ("test-direct-swap.pkrvars.hcl", False, False),
        ("test-direct-swap.pkrvars.hcl", True, True),
        ("test-lvm-swap.pkrvars.hcl", False, False),
        ("test-lvm-swap.pkrvars.hcl", True, True),
    ],
)
def test_storage_binds_physical_partitions_and_honors_swap(
    tmp_path: Path, fixture: str, use_swap: bool, expected_swap: bool
) -> None:
    values = storage_values(fixture)
    values["vm_disk_device"] = "nvme0n1"
    values["vm_disk_use_swap"] = use_swap
    rendered = render_template(
        tmp_path,
        RHEL_ROOT / "data/storage.pkrtpl.hcl",
        {
            "device": values["vm_disk_device"],
            "swap": values["vm_disk_use_swap"],
            "partitions": values["vm_disk_partitions"],
            "lvm": values["vm_disk_lvm"],
        },
    )
    assert "clearpart --all --initlabel --drives=nvme0n1" in rendered
    physical = [line for line in rendered.splitlines() if line.startswith("part ")]
    assert physical
    assert all("--ondisk=nvme0n1" in line for line in physical)
    assert (" swap " in f" {rendered} ") is expected_swap


@pytest.mark.parametrize(
    "fixture",
    [
        "test-direct.pkrvars.hcl",
        "test-direct-swap.pkrvars.hcl",
        "test-lvm.pkrvars.hcl",
        "test-lvm-swap.pkrvars.hcl",
    ],
)
def test_rendered_storage_has_valid_groups_mounts_and_final_grow(
    tmp_path: Path, fixture: str
) -> None:
    values = storage_values(fixture)
    rendered = render_template(
        tmp_path,
        RHEL_ROOT / "data/storage.pkrtpl.hcl",
        {
            "device": values["vm_disk_device"],
            "swap": values["vm_disk_use_swap"],
            "partitions": values["vm_disk_partitions"],
            "lvm": values["vm_disk_lvm"],
        },
    )
    lines = rendered.splitlines()
    physical_volumes = {
        match.group(1)
        for line in lines
        if (match := re.match(r"part pv\.([^ ]+)", line))
    }
    volume_groups = {
        match.group(1)
        for line in lines
        if (match := re.match(r"volgroup ([^ ]+) pv\.[^ ]+", line))
    }
    assert volume_groups == physical_volumes

    mounts = []
    for line in lines:
        match = re.match(r"(?:part|logvol) (/[^ ]+)", line)
        if match:
            mounts.append(match.group(1))
    assert len(mounts) == len(set(mounts))

    physical = [line for line in lines if line.startswith("part ")]
    assert all("--grow" not in line for line in physical[:-1])
    for group in values["vm_disk_lvm"]:
        group_lines = [
            line
            for line in lines
            if line.startswith("logvol ") and f"--vgname={group['name']}" in line
        ]
        assert all("--grow" not in line for line in group_lines[:-1])


def test_additional_packages_are_sorted_deduplicated_and_rendered(
    tmp_path: Path,
) -> None:
    packages = evaluate_rhel_local(
        tmp_path,
        "local.additional_packages",
        'additional_packages = ["vim-enhanced", "curl", "curl"]\n',
    )
    assert packages == "curl\nvim-enhanced"
    kickstart = render_template(
        tmp_path,
        RHEL_ROOT / "data/ks.pkrtpl.hcl",
        {
            "vm_guest_os_language": "en_US",
            "vm_guest_os_keyboard": "us",
            "vm_guest_os_timezone": "UTC",
            "build_username": "builder",
            "build_password_encrypted": "$6$test",
            "network": "network --device=ens192 --bootproto=dhcp",
            "storage": "part / --size=100 --grow --ondisk=sda",
            "additional_packages": packages,
        },
    )
    package_section = kickstart.split("%packages", 1)[1].split("%end", 1)[0]
    assert "\ncurl\nvim-enhanced\n" in package_section


@pytest.mark.parametrize(
    "malicious",
    ["--nocore", "curl;reboot", "curl\n%post", "$(reboot)", "curl example"],
)
def test_additional_packages_reject_injection(tmp_path: Path, malicious: str) -> None:
    result = run_packer(
        [
            "validate",
            *console_var_files(
                tmp_path, f"additional_packages = [{json.dumps(malicious)}]\n"
            ),
            str(combined_rhel_config(tmp_path)),
        ],
    )
    assert result.returncode != 0
    assert "Additional packages must contain" in result.stdout + result.stderr


def test_rhel_templates_are_packer_formatted_and_valid(tmp_path: Path) -> None:
    formatted = run_packer(["fmt", "-check", str(RHEL_ROOT)])
    assert formatted.returncode == 0, formatted.stdout + formatted.stderr
    syntax = run_packer(["validate", "-syntax-only", str(RHEL_ROOT)])
    assert syntax.returncode == 0, syntax.stdout + syntax.stderr
    validated = run_packer(
        [
            "validate",
            *console_var_files(
                tmp_path,
                'vsphere_username = "test-user"\n'
                'vsphere_password = "test-password"\n'
                'rhsm_activation_key = "test-key"\n'
                'rhsm_organization = "test-org"\n',
            ),
            str(combined_rhel_config(tmp_path)),
        ]
    )
    assert validated.returncode == 0, validated.stdout + validated.stderr
