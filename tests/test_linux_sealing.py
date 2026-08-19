from __future__ import annotations

import re
import shlex
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "ansible/roles/seal"


def linux_templates() -> list[Path]:
    return [
        template
        for template in (ROOT / "builds/linux").glob("**/*.pkr.hcl")
        if 'provisioner "ansible"' in template.read_text()
    ]


def test_sealing_role_installs_restricted_root_owned_command() -> None:
    tasks = (ROLE / "tasks/main.yml").read_text()
    assert "owner: root" in tasks
    assert "group: root" in tasks
    assert 'mode: "0700"' in tasks
    assert "enable_cloudinit | bool" in tasks
    assert "build_username != ansible_username" in tasks


def test_final_command_has_fail_closed_credential_and_bootstrap_contract() -> None:
    script = (ROLE / "templates/seal-linux-image.sh.j2").read_text()
    assert "trap 'power_off $?' 0 1 2 15" in script
    assert script.index("command -v cloud-init") < script.index("usermod -p '!' -s")
    assert script.index("usermod -p '!' -s") < script.index("write_attestation sealed")
    assert script.index("write_attestation sealed") < script.rindex("sync\n")
    assert "authorized_keys" in script
    assert 'rm -f "/etc/sudoers.d/$account"' in script
    assert "passwd --lock" not in script
    assert "for privileged_group in sudo wheel" in script
    assert 'gpasswd -d "$account" "$privileged_group"' in script
    assert "nologin_shell" in script
    assert "chage --expiredate 1" in script
    assert "cloud-init clean --logs --machine-id" in script
    for path in (
        "/var/lib/cloud/data",
        "/var/lib/cloud/instance",
        "/var/lib/cloud/instances",
        "/var/lib/cloud/seed",
        "/var/log/cloud-init.log",
        "/var/log/cloud-init-output.log",
    ):
        assert f"test ! -e {path}" in script
    assert "test ! -s /etc/machine-id" in script
    assert 'test "$(readlink /var/lib/dbus/machine-id)" = /etc/machine-id' in script
    assert "find /tmp /var/tmp -xdev -depth -mindepth 1 -delete" in script
    assert re.search(r"chmod 0600 .+attestation\.json\.tmp", script)


def test_shutdown_is_preflighted_and_failure_is_attested_after_mutation() -> None:
    script = (ROLE / "templates/seal-linux-image.sh.j2").read_text()
    preflight = 'test "$has_systemctl" -eq 1 || test "$has_shutdown" -eq 1 || test "$has_poweroff" -eq 1'
    assert script.index(preflight) < script.index("mutation_started=1")
    assert script.index("mutation_started=1") < script.index("usermod -p '!' -s")
    assert "write_attestation failed || true" in script
    assert "systemctl poweroff --no-block || true" in script
    assert "systemctl --force --force poweroff || true" in script
    assert "shutdown -P now || true" in script
    assert "poweroff -f || true" in script
    assert "trap - 0 1 2 15" in script


def test_identity_revocation_is_repeat_safe_and_does_not_retain_hashes() -> None:
    script = (ROLE / "templates/seal-linux-image.sh.j2").read_text()
    assert 'if passwd_entry=$(getent passwd "$account")' in script
    assert 'if group_entry=$(getent group "$privileged_group")' in script
    assert "usermod -p '!'" in script
    assert "passwd --lock" not in script
    assert 'rm -f "$home/.ssh/authorized_keys"' in script
    assert 'rm -f "/etc/sudoers.d/$account"' in script


def test_temp_cleanup_removes_visible_and_hidden_direct_entries(
    tmp_path: Path,
) -> None:
    script = (ROLE / "templates/seal-linux-image.sh.j2").read_text()
    cleanup = next(line for line in script.splitlines() if line.startswith("find /tmp"))
    assert "-xdev" in cleanup
    assert "-mindepth 1" in cleanup
    assert "-depth" in cleanup
    assert "-delete" in cleanup
    assert "rm -rf" not in cleanup

    first = tmp_path / "first"
    second = tmp_path / "second"
    outside = tmp_path / "outside"
    first.mkdir()
    second.mkdir()
    outside.write_text("preserved")
    (first / "visible").write_text("data")
    (first / ".hidden").write_text("data")
    (first / ".hidden-dir").mkdir()
    (first / ".hidden-dir" / "nested").write_text("data")
    (second / ".outside-link").symlink_to(outside)

    modeled = cleanup.replace(
        "/tmp /var/tmp", f"{shlex.quote(str(first))} {shlex.quote(str(second))}"
    )
    result = subprocess.run(
        ["sh", "-c", modeled], text=True, capture_output=True, check=False
    )
    assert result.returncode == 0, result.stderr
    assert first.is_dir() and list(first.iterdir()) == []
    assert second.is_dir() and list(second.iterdir()) == []
    assert outside.read_text() == "preserved"


def test_all_distro_temp_finds_include_hidden_entries() -> None:
    clean = ROOT / "ansible/roles/clean/tasks"
    for family in ("debian", "redhat", "photon", "suse"):
        tasks = (clean / f"{family}.yml").read_text()
        temp_find = tasks[tasks.index("- name: Finding the /tmp directories.") :]
        temp_find = temp_find[: temp_find.index("register: find_tmp_directories")]
        assert "hidden: true" in temp_find


def test_attestation_is_non_secret_and_restricted_to_contract_state() -> None:
    script = (ROLE / "templates/seal-linux-image.sh.j2").read_text()
    attestation = next(
        line for line in script.splitlines() if '\\"bootstrap\\"' in line
    )
    for field in ("bootstrap", "credentials", "platform", "schema_version", "status"):
        assert f'\\"{field}\\"' in attestation
    assert not re.search(
        r"password|key|token|secret|username", attestation, re.IGNORECASE
    )


def test_all_linux_templates_seal_through_passwordless_final_shutdown() -> None:
    templates = linux_templates()
    assert len(templates) == 23
    for template in templates:
        source = template.read_text()
        assert (
            'shutdown_command  = "sudo -n /usr/local/sbin/seal-linux-image"' in source
        )
        assert '"--extra-vars", "enable_cloudinit=true"' in source
        assert "build_password}' | sudo" not in source


def test_readiness_precedes_final_sealing_role() -> None:
    playbook = (ROOT / "ansible/linux-playbook.yml").read_text()
    assert playbook.index("- clean") < playbook.index("- cloud_init_ready")
    assert playbook.index("- cloud_init_ready") < playbook.index("- seal")
    assert playbook.rstrip().endswith("- seal")


def test_debian_11_is_rejected_before_sealing() -> None:
    base = (ROOT / "ansible/roles/base/tasks/debian.yml").read_text()
    configure = (ROOT / "ansible/roles/configure/tasks/debian.yml").read_text()
    debian_11 = (ROOT / "builds/linux/debian/11/linux-debian.pkr.hcl").read_text()
    playbook = (ROOT / "ansible/linux-playbook.yml").read_text()

    assert "name: cloud-init" in base
    assert "when: enable_cloudinit == 'true'" in base
    assert "distribution_version'] | int) >= 12" not in base
    assert "datasource_list: [ VMware, OVF, None ]" in configure
    assert '"--extra-vars", "enable_cloudinit=true"' in debian_11
    assert "Reject Debian 11 before provisioning roles" in playbook
    assert "distribution_major_version'] == '11'" in playbook
    assert "cloud-init >= 21.3" in playbook
    assert playbook.index("pre_tasks:") < playbook.index("roles:")
    assert playbook.index("- cloud_init_ready") < playbook.index("- seal")
