from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SENSITIVE_VARIABLES = {
    "ansible_key",
    "build_key",
    "build_password",
    "build_password_encrypted",
    "communicator_proxy_password",
    "rhsm_activation_key",
    "scc_code",
    "vsphere_password",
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
