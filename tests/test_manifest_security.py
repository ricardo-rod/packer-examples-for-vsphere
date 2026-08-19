from __future__ import annotations

import json
import re
import secrets
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SENSITIVE_VARIABLES = {
    "ansible_key",
    "build_key",
    "build_password",
    "build_password_encrypted",
    "communicator_proxy_password",
    "rhsm_activation_key",
    "rhsm_organization",
    "scc_email",
    "scc_code",
    "vsphere_password",
}
APPROVED_INFISICAL_PACKER_VARIABLES = {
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
    "scc_email",
    "scc_code",
    "hcp_client_id",
    "hcp_client_secret",
    "hcp_project_id",
    "HCP_CLIENT_ID",
    "HCP_CLIENT_SECRET",
    "HCP_PROJECT_ID",
}


def manifest_custom_data(source: str) -> str:
    manifest_start = source.index('post-processor "manifest"')
    custom_start = source.index("custom_data = {", manifest_start)
    block_start = source.index("{", custom_start)
    depth = 0
    for position in range(block_start, len(source)):
        if source[position] == "{":
            depth += 1
        elif source[position] == "}":
            depth -= 1
            if depth == 0:
                return source[block_start + 1 : position]
    raise AssertionError("manifest custom_data block is not balanced")


def manifest_templates() -> list[Path]:
    return [
        template
        for template in (ROOT / "builds").glob("**/*.pkr.hcl")
        if 'post-processor "manifest"' in template.read_text()
    ]


def test_all_manifests_exclude_secret_bearing_variables() -> None:
    templates = manifest_templates()
    assert len(templates) == 27

    for template in templates:
        references = set(
            re.findall(
                r"\bvar\.([A-Za-z0-9_]+)", manifest_custom_data(template.read_text())
            )
        )
        assert references.isdisjoint(SENSITIVE_VARIABLES), template.relative_to(ROOT)


def test_manifest_projection_does_not_disclose_runtime_canary() -> None:
    canary = secrets.token_urlsafe(48)

    for template in manifest_templates():
        custom_data = manifest_custom_data(template.read_text())
        projected = re.sub(
            r"\bvar\.([A-Za-z0-9_]+)",
            lambda match: (
                canary if match.group(1) in SENSITIVE_VARIABLES else "public-value"
            ),
            custom_data,
        )
        serialized = json.dumps({"custom_data": projected})
        assert canary not in serialized, template.relative_to(ROOT)


def test_ansible_extra_vars_do_not_contain_secret_values() -> None:
    forbidden = {
        "build_password",
        "build_password_encrypted",
        "communicator_proxy_password",
        "rhsm_activation_key",
        "rhsm_organization",
        "scc_email",
        "scc_code",
        "vsphere_password",
    }
    templates = manifest_templates()
    assert len(templates) == 27
    for template in templates:
        source = template.read_text()
        extra_arguments = source.split("extra_arguments = [", 1)[1].split("]", 1)[0]
        references = set(re.findall(r"\$\{var\.([A-Za-z0-9_]+)\}", extra_arguments))
        assert references.isdisjoint(forbidden), template.relative_to(ROOT)


def test_all_rhel_templates_transport_rhsm_metadata_outside_ansible_argv() -> None:
    templates = sorted((ROOT / "builds/linux/rhel").glob("*/linux-rhel.pkr.hcl"))
    assert {template.parent.name for template in templates} == {"8", "9", "10"}

    for template in templates:
        source = template.read_text()
        assert "PACKER_RHSM_ORGANIZATION=${var.rhsm_organization}" in source
        assert "rhsm_activation_key=" not in source
        assert "rhsm_organization=" not in source
        assert "rhsm_organization=${var.rhsm_organization}" not in source

        variables = (template.parent / "variables.pkr.hcl").read_text()
        organization = re.search(
            r'variable "rhsm_organization" \{(?P<body>.*?)\n\}',
            variables,
            re.DOTALL,
        )
        assert organization is not None
        assert re.search(r"\bsensitive\s*=\s*true\b", organization.group("body"))

    redhat_tasks = (ROOT / "ansible/roles/base/tasks/redhat.yml").read_text()
    assert (
        "activationkey: \"{{ lookup('ansible.builtin.env', "
        "'PACKER_RHSM_ACTIVATION_KEY') }}\"" in redhat_tasks
    )
    assert (
        "org_id: \"{{ lookup('ansible.builtin.env', 'PACKER_RHSM_ORGANIZATION') }}\""
        in redhat_tasks
    )


def pkrvars_assignments(source: str) -> set[str]:
    return set(re.findall(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", source))


def test_approved_infisical_keys_are_absent_from_tracked_pkrvars_examples() -> None:
    for example in (ROOT / "builds").glob("**/*.pkrvars.hcl.example"):
        assert pkrvars_assignments(example.read_text()).isdisjoint(
            APPROVED_INFISICAL_PACKER_VARIABLES
        ), example.relative_to(ROOT)


def test_config_sh_cannot_generate_explicit_infisical_overrides(tmp_path: Path) -> None:
    destination = tmp_path / "config"
    result = subprocess.run(
        [str(ROOT / "config.sh"), str(destination)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    scc = destination / "scc.pkrvars.hcl"
    assert scc.is_file()
    assert pkrvars_assignments(scc.read_text()).isdisjoint({"scc_email", "scc_code"})
    for generated in destination.glob("*.pkrvars.hcl"):
        assert pkrvars_assignments(generated.read_text()).isdisjoint(
            APPROVED_INFISICAL_PACKER_VARIABLES
        ), generated.name


def test_tracked_images_catalog_contains_no_infisical_key_names() -> None:
    catalog = (ROOT / "packer-images.example.yaml").read_text()
    assert all(name not in catalog for name in APPROVED_INFISICAL_PACKER_VARIABLES)
