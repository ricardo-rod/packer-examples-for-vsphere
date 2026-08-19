from __future__ import annotations

import re
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/seal_windows"


def windows_templates() -> list[Path]:
    return [
        template
        for template in (ROOT / "builds/windows").glob("**/*.pkr.hcl")
        if 'provisioner "ansible"' in template.read_text()
    ]


def test_windows_role_rejects_builtin_administrator_and_restricts_script() -> None:
    tasks = (ROLE / "tasks/main.yml").read_text()
    assert "build_username | lower != 'administrator'" in tasks
    assert "ansible.windows.win_acl_inheritance" in tasks
    assert "ansible.windows.win_acl" in tasks
    assert "NT AUTHORITY\\SYSTEM" in tasks
    assert "BUILTIN\\Administrators" in tasks
    assert "rights: ReadAndExecute" not in tasks


def test_windows_final_shutdown_disables_build_access_before_sysprep() -> None:
    script = (ROLE / "templates/Seal-WindowsImage.ps1.j2").read_text()
    assert script.index("Disable-LocalUser") < script.index("Start-Process")
    assert "DefaultPassword" in script
    assert "'/generalize', '/oobe', '/shutdown', '/quiet', '/mode:vm'" in script
    assert "Stop-Computer -Force" in script
    assert "finally" not in script
    assert "catch" in script
    assert script.index("$sysprepScheduledShutdown = $true") < script.index("catch")
    assert "if (-not $sysprepScheduledShutdown)" in script


def test_windows_installation_credentials_and_setup_caches_are_scrubbed() -> None:
    script = (ROLE / "templates/Seal-WindowsImage.ps1.j2").read_text()
    canary = secrets.token_urlsafe(48)
    assert canary not in script
    for path in (
        "C:\\Autounattend.xml",
        "C:\\Unattend.xml",
        "$env:SystemRoot\\Panther\\Unattend.xml",
        "$env:SystemRoot\\Panther\\Unattend\\Unattend.xml",
        "$env:SystemRoot\\Panther\\UnattendGC",
        "$env:SystemRoot\\Panther\\setupact.log",
        "$env:SystemRoot\\Panther\\setuperr.log",
        "$env:SystemRoot\\System32\\Sysprep\\unattend.xml",
    ):
        assert path in script
    assert "Remove-Item -LiteralPath $_ -Recurse -Force" in script
    assert script.index("Remove-Item -LiteralPath") < script.index("Start-Process")
    for value in (
        "DefaultPassword",
        "DefaultUserName",
        "DefaultDomainName",
        "AutoLogonSID",
        "ForceAutoLogon",
    ):
        assert value in script


def test_windows_attestation_contains_no_identity_or_secret() -> None:
    script = (ROLE / "templates/Seal-WindowsImage.ps1.j2").read_text()
    record = script.split("$record = [ordered]@{", 1)[1].split("\n    }", 1)[0]
    assert set(re.findall(r"^\s*([a-z_]+)\s*=", record, re.MULTILINE)) == {
        "bootstrap",
        "credentials",
        "platform",
        "schema_version",
        "status",
    }
    assert not re.search(r"password|key|token|secret|username", record, re.IGNORECASE)


def test_all_windows_templates_use_generalizing_final_shutdown() -> None:
    templates = windows_templates()
    assert len(templates) == 4
    for template in templates:
        source = template.read_text()
        assert "shutdown_command  = var.vm_shutdown_command" in source
        assert "PACKER_ANSIBLE_PASSWORD=${var.build_password}" in source
        assert "ansible_password='${var.build_password}'" not in source
        assert (
            "ansible_password={{ lookup('env', 'PACKER_ANSIBLE_PASSWORD') }}" in source
        )

        variables = (template.parent / "variables.pkr.hcl").read_text()
        assert 'default     = "schtasks.exe /Run /TN ImageSealing"' in variables


def test_windows_sealing_role_is_last() -> None:
    playbook = (ROOT / "ansible/windows-playbook.yml").read_text()
    assert playbook.rstrip().endswith("- seal_windows")


def test_windows_handoff_runs_as_system_with_one_successful_shutdown_request() -> None:
    tasks = (ROLE / "tasks/main.yml").read_text()
    script = (ROLE / "templates/Seal-WindowsImage.ps1.j2").read_text()
    assert "New-ScheduledTaskPrincipal -UserId 'SYSTEM'" in tasks
    assert "Register-ScheduledTask -TaskName 'ImageSealing'" in tasks
    assert "Unregister-ScheduledTask -TaskName 'ImageSealing'" in script
    assert script.count("'/shutdown'") == 1
    assert script.count("Stop-Computer -Force") == 1
    assert script.index("Start-Process") < script.index(
        "$sysprepScheduledShutdown = $true"
    )
