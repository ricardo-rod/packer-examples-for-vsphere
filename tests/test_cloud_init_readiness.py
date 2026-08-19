from __future__ import annotations

import base64
import copy
import importlib.util
import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
READINESS = ROOT / "ansible/roles/cloud_init_ready/tasks/main.yml"
VALIDATOR_PATH = (
    ROOT / "ansible/roles/cloud_init_ready/files/verify-vmware-cloud-init.py"
)
GUESTINFO_ROOT = ROOT / "terraform/vsphere-virtual-machine"

spec = importlib.util.spec_from_file_location("cloud_init_validator", VALIDATOR_PATH)
assert spec is not None and spec.loader is not None
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)

VALID_CONFIG = yaml.safe_load(
    """
disable_vmware_customization: false
datasource_list: [VMware, OVF, None]
datasource:
  VMware: {}
"""
)


def build_templates(platform: str) -> list[Path]:
    return sorted(
        template
        for template in (ROOT / "builds" / platform).glob("**/*.pkr.hcl")
        if 'provisioner "ansible"' in template.read_text()
    )


def validate_with(path: tuple[str, ...], value: object) -> None:
    config = copy.deepcopy(VALID_CONFIG)
    target = config
    for key in path[:-1]:
        target = target.setdefault(key, {})
    target[path[-1]] = value
    validator.validate_config(config)


def expected_ci_records() -> list[tuple[str, tuple[str, ...]]]:
    blocked = ROOT / "builds/linux/debian/11"
    records = [
        (template.parent.relative_to(ROOT).as_posix() + "/", ())
        for template in build_templates("linux")
        if template.parent != blocked
    ]
    for template in build_templates("windows"):
        path = template.parent.relative_to(ROOT).as_posix() + "/"
        sources = [
            f"vsphere-iso.{name}"
            for name in re.findall(
                r'source "vsphere-iso" "([^"]+)"', template.read_text()
            )
        ]
        assert sources
        records.append((path, ()))
        if "/server/" in path:
            records.extend(
                (path, tuple(sorted(source for source in sources if edition in source)))
                for edition in ("standard", "datacenter")
            )
        else:
            records.extend(
                (path, tuple(sorted(source for source in sources if edition in source)))
                for edition in ("-ent", "-pro")
            )
    assert all(not only or len(only) in {1, 2} for _, only in records)
    return records


def source_ci_records() -> list[tuple[str, tuple[str, ...]]]:
    document = yaml.safe_load((ROOT / "build-ci.yaml").read_text())
    return [
        (entry["build"]["path"], tuple(sorted(entry["build"].get("only", []))))
        for menu in document["menu"]
        for entry in menu["submenu"]
    ]


def generated_ci_records() -> list[tuple[str, tuple[str, ...]]]:
    document = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text())
    records = []
    for job in document.values():
        if not isinstance(job, dict) or job.get("extends") != ".packer-build":
            continue
        variables = job["variables"]
        path = variables["INPUT_PATH"].removeprefix("$SCRIPT_PATH/")
        only_value = variables.get("BUILD_ONLY", "")
        only = (
            tuple(sorted(only_value.removeprefix("--only ").split(",")))
            if only_value
            else ()
        )
        records.append((path, only))
    return records


def test_actual_build_matrix_and_ci_jobs_are_exactly_equal() -> None:
    linux = build_templates("linux")
    windows = build_templates("windows")
    expected = expected_ci_records()
    source = source_ci_records()
    generated = generated_ci_records()

    assert len(linux) == 23
    assert len(windows) == 4
    assert len(expected) == len(set(expected)) == 34
    assert len(source) == len(set(source)) == len(expected)
    assert len(generated) == len(set(generated)) == len(expected)
    assert set(source) == set(generated) == set(expected)
    expected_paths = {record[0] for record in expected}
    assert all((ROOT / path).is_dir() for path in expected_paths)
    assert "builds/linux/debian/11/" not in expected_paths
    assert "builds/linux/rhel/7/" not in expected_paths
    template = (ROOT / "build-ci.tmpl").read_text()
    assert "builds/linux/debian/11/" not in template
    assert "builds/linux/rhel/7/" not in template
    assert "-on-error=cleanup" in template


def test_all_linux_builds_force_cloud_init_and_use_readiness_role() -> None:
    templates = build_templates("linux")
    playbook = (ROOT / "ansible/linux-playbook.yml").read_text()

    for template in templates:
        assert '"--extra-vars", "enable_cloudinit=true"' in template.read_text()
    assert playbook.index("pre_tasks:") < playbook.index("roles:")
    assert playbook.index("- configure") < playbook.index("- clean")
    assert playbook.index("- clean") < playbook.index("- cloud_init_ready")
    assert playbook.index("- cloud_init_ready") < playbook.index("- seal")


@pytest.mark.parametrize(
    "value",
    ["VMware", "NotVMware", None, {}, 0, ["NotVMware"], [{"VMware": {}}]],
)
def test_validator_rejects_non_list_or_inexact_datasources(value: object) -> None:
    with pytest.raises(validator.ConfigError):
        validate_with(("datasource_list",), value)


@pytest.mark.parametrize("value", [None, 0, 1, "false", "true", [], {}, True])
def test_validator_requires_exact_false_customization(value: object) -> None:
    with pytest.raises(validator.ConfigError):
        validate_with(("disable_vmware_customization",), value)


@pytest.mark.parametrize("value", [None, 0, 1, "false", "true", [], {}, False])
def test_validator_rejects_non_boolean_or_false_raw_data(value: object) -> None:
    with pytest.raises(validator.ConfigError):
        validate_with(("datasource", "VMware", "allow_raw_data"), value)


@pytest.mark.parametrize("value", [None, 0, 1, "false", "true", [], {}, True])
def test_validator_rejects_non_boolean_or_true_network_disable(value: object) -> None:
    with pytest.raises(validator.ConfigError):
        validate_with(("disable_network_activation",), value)


@pytest.mark.parametrize("value", [None, 0, 1, "disabled", [], "false"])
def test_validator_rejects_malformed_or_disabled_network_config(value: object) -> None:
    with pytest.raises(validator.ConfigError):
        validate_with(("network", "config"), value)


def test_validator_accepts_only_the_intended_optional_boolean_states() -> None:
    validator.validate_config(copy.deepcopy(VALID_CONFIG))
    validate_with(("datasource", "VMware", "allow_raw_data"), True)
    validate_with(("disable_network_activation",), False)
    validate_with(("network",), {})


@pytest.mark.parametrize("value", [None, 0, 1, "disabled", [], True])
def test_validator_rejects_non_mapping_network_values(value: object) -> None:
    with pytest.raises(validator.ConfigError):
        validate_with(("network",), value)


@pytest.mark.parametrize("key", ["disable_vmware_customization", "datasource_list"])
def test_validator_rejects_missing_required_policy_keys(key: str) -> None:
    config = copy.deepcopy(VALID_CONFIG)
    del config[key]
    with pytest.raises(validator.ConfigError):
        validator.validate_config(config)


def test_validator_errors_do_not_disclose_config_values() -> None:
    secret_like = "do-not-print-this-value"
    with pytest.raises(validator.ConfigError) as error:
        validate_with(("datasource_list",), secret_like)
    assert secret_like not in str(error.value)


def test_validator_rejects_skip_network_files_and_kernel_state(tmp_path: Path) -> None:
    marker = tmp_path / "99-disable-network-config.cfg"
    marker.write_text("network: {config: disabled}\n")
    with pytest.raises(validator.ConfigError):
        validator.validate_skip_network_state((marker,), "")
    with pytest.raises(validator.ConfigError):
        validator.validate_skip_network_state((), "quiet network-config=disabled")
    with pytest.raises(validator.ConfigError):
        validator.validate_skip_network_state((), "cloud-init=disabled quiet")
    validator.validate_skip_network_state((), "quiet network-config=dhcp")


def readiness_tasks() -> list[dict[str, object]]:
    tasks = yaml.safe_load(READINESS.read_text())
    assert isinstance(tasks, list)
    return tasks


@pytest.mark.parametrize(
    ("services", "expected"),
    [
        ({"open-vm-tools.service": {"state": "running"}}, True),
        ({"vmtoolsd.service": {"state": "running"}}, True),
        ({"open-vm-tools.service": {"state": "stopped"}}, False),
        ({"vmtoolsd.service": {"state": "active"}}, False),
        ({"vmtoolsd": {"state": "running"}}, False),
        ({}, False),
    ],
)
def test_vmware_tools_service_expression_uses_exact_units_and_state(
    services: dict[str, dict[str, str]], expected: bool
) -> None:
    task = next(
        task
        for task in readiness_tasks()
        if task["name"] == "Require an active VMware Tools service"
    )
    expression = task["ansible.builtin.assert"]["that"][0]
    assert "open-vm-tools.service" in expression
    assert "vmtoolsd.service" in expression
    assert "== 'running'" in expression
    running = any(
        services.get(unit, {}).get("state") == "running"
        for unit in ("open-vm-tools.service", "vmtoolsd.service")
    )
    assert running is expected


def test_readiness_commands_are_read_only_and_check_mode_deterministic() -> None:
    tasks = readiness_tasks()
    command_tasks = [
        task
        for task in tasks
        if "ansible.builtin.command" in task or "ansible.builtin.script" in task
    ]
    assert command_tasks
    assert all(task.get("changed_when") is False for task in command_tasks)
    assert all(task.get("check_mode") is False for task in command_tasks)
    assert all(
        "async" not in task and "ansible.builtin.shell" not in task for task in tasks
    )
    assert any("ansible.builtin.service_facts" in task for task in tasks)


def test_photon_has_one_ansible_tools_guarantee_after_installer() -> None:
    base_vars = (ROOT / "ansible/roles/base/vars/main.yml").read_text()
    photon_tasks = (ROOT / "ansible/roles/base/tasks/photon.yml").read_text()

    assert "- open-vm-tools" not in base_vars
    assert photon_tasks.count("name: open-vm-tools") == 1
    assert "ansible.builtin.package:" in photon_tasks
    assert "installer-provided open-vm-tools" in photon_tasks
    for version in ("4", "5"):
        installer = ROOT / f"builds/linux/photon/{version}/data/ks.pkrtpl.hcl"
        assert installer.read_text().count('"open-vm-tools"') == 1


def test_debian_11_routes_fail_closed_before_provisioning() -> None:
    build_script = (ROOT / "build.sh").read_text()
    playbook = (ROOT / "ansible/linux-playbook.yml").read_text()
    catalog = (ROOT / "build-ci.yaml").read_text()
    template = (ROOT / "build-ci.tmpl").read_text()
    gitlab = (ROOT / ".gitlab-ci.yml").read_text()

    guard = '"$dist" == "Debian" && "$version" == "11"'
    assert build_script.index(guard) < build_script.index('scripts/packer-run" -- init')
    assert build_script.index(guard) < build_script.index(
        'run_packer_build "$vsphere_vars"'
    )
    assert playbook.index(
        "Reject Debian 11 before provisioning roles"
    ) < playbook.index("roles:")
    assert "builds/linux/debian/11/" not in catalog
    assert "builds/linux/debian/11/" not in gitlab
    assert "-on-error=cleanup" in template
    assert "-on-error=cleanup" in gitlab
    assert "-on-error=ask" not in template
    assert "-on-error=ask" not in gitlab
    packer_run_source = (ROOT / "scripts/packer-run").read_text()
    assert packer_run_source.index("enforce_path_boundary(packer_args)") < (
        packer_run_source.index("readiness = subprocess.run")
    )


@pytest.mark.parametrize(
    "value",
    ["name: value", "name # comment", "line1\nline2", 'quoted "value"', "control\x01"],
)
def test_terraform_yamlencode_roundtrips_dangerous_scalars(
    value: str, tmp_path: Path
) -> None:
    expression = (
        "base64encode(yamlencode({"
        f'"instance-id" = {json.dumps(value)}, '
        f'"local-hostname" = {json.dumps(value)}'
        "}))\n"
    )
    result = subprocess.run(
        ["terraform", "console", "-no-color"],
        cwd=tmp_path,
        input=expression,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    rendered = base64.b64decode(json.loads(result.stdout.strip())).decode()
    assert yaml.safe_load(rendered) == {
        "instance-id": value,
        "local-hostname": value,
    }


def test_all_guestinfo_examples_use_yamlencode_and_hostname_validation() -> None:
    examples = sorted(GUESTINFO_ROOT.glob("*linux-cloud-init*"))
    assert len(examples) == 4
    hostname_pattern = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

    for example in examples:
        main = (example / "main.tf").read_text()
        variables = (example / "variables.tf").read_text()
        assert "base64encode(yamlencode({" in main
        assert '"instance-id"    = var.vm_name' in main
        assert '"local-hostname" = var.vm_name' in main
        assert "templatefile(" not in main
        assert not list(example.glob("metadata*"))
        assert hostname_pattern.pattern in variables
    assert hostname_pattern.fullmatch("vm-01")
    for invalid in ("name: value", "name # comment", "line\nbreak", "bad_name", "-bad"):
        assert hostname_pattern.fullmatch(invalid) is None


def test_dead_cloud_init_variable_is_absent_from_active_source() -> None:
    offenders = []
    for path in ROOT.rglob("*"):
        if (
            not path.is_file()
            or ".git" in path.parts
            or "__pycache__" in path.parts
            or "tests" in path.parts
            or path.name == "CHANGELOG.md"
        ):
            continue
        if "vm_guest_os_cloudinit" in path.read_text(errors="ignore"):
            offenders.append(path.relative_to(ROOT).as_posix())
    assert offenders == []


def test_documentation_states_block_and_platform_contracts() -> None:
    build_docs = (ROOT / "docs/getting-started/build.md").read_text()
    index_docs = (ROOT / "docs/index.md").read_text()

    for phrase in (
        "cloud-init 21.3 or newer",
        "DataSourceVMware",
        "open-vm-tools",
        "disable_vmware_customization: false",
        "network: {config: disabled}",
        "Guest Customization and VMware GuestInfo are distinct",
        "do **not** create a replacement SSH user",
        "Debian 11 is build-blocked",
        "`build.sh` and `scripts/packer-run` reject Debian 11",
        "Do not combine `clone.customize` with GuestInfo raw data",
    ):
        assert phrase in build_docs
    assert (
        "Windows templates use VMware Tools guest customization and Sysprep"
        in index_docs
    )
    assert "do not install or require\nCloudbase-Init" in index_docs
