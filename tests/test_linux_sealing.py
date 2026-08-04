from __future__ import annotations

import re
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
    assert "trap power_off EXIT HUP INT TERM" in script
    assert script.index("command -v cloud-init") < script.index("usermod -p '!' -s")
    assert script.index("datasource_list:.*VMware") < script.index("usermod -p '!' -s")
    assert script.index("usermod -p '!' -s") < script.index("attestation.json.tmp")
    assert script.index("attestation.json.tmp") < script.rindex("sync\n")
    assert "authorized_keys" in script
    assert 'rm -f "/etc/sudoers.d/$account"' in script
    assert "passwd --lock" not in script
    assert "for privileged_group in sudo wheel" in script
    assert 'gpasswd -d "$account" "$privileged_group"' in script
    assert "nologin_shell" in script
    assert "chage --expiredate 1" in script
    assert "cloud-init clean --logs --machine-id" in script
    assert "rm -rf /tmp/* /var/tmp/*" in script
    assert re.search(r"chmod 0600 .+attestation\.json\.tmp", script)


def test_identity_revocation_is_repeat_safe_and_does_not_retain_hashes() -> None:
    script = (ROLE / "templates/seal-linux-image.sh.j2").read_text()
    assert 'if passwd_entry=$(getent passwd "$account")' in script
    assert 'if group_entry=$(getent group "$privileged_group")' in script
    assert "usermod -p '!'" in script
    assert "passwd --lock" not in script
    assert 'rm -f "$home/.ssh/authorized_keys"' in script
    assert 'rm -f "/etc/sudoers.d/$account"' in script


def test_attestation_is_non_secret_and_restricted_to_contract_state() -> None:
    script = (ROLE / "templates/seal-linux-image.sh.j2").read_text()
    attestation = script.split("<<'EOF'\n", 1)[1].split("\nEOF", 1)[0]
    assert set(re.findall(r'"([a-z_]+)":', attestation)) == {
        "bootstrap",
        "credentials",
        "platform",
        "schema_version",
        "status",
    }
    assert not re.search(r"password|key|token|secret|username", attestation, re.I)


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


def test_sealing_role_is_last() -> None:
    playbook = (ROOT / "ansible/linux-playbook.yml").read_text()
    assert playbook.rstrip().endswith("- seal")


def test_debian_11_installs_and_configures_cloud_init_before_sealing() -> None:
    base = (ROOT / "ansible/roles/base/tasks/debian.yml").read_text()
    configure = (ROOT / "ansible/roles/configure/tasks/debian.yml").read_text()
    debian_11 = (ROOT / "builds/linux/debian/11/linux-debian.pkr.hcl").read_text()
    playbook = (ROOT / "ansible/linux-playbook.yml").read_text()

    assert "name: cloud-init" in base
    assert "when: enable_cloudinit == 'true'" in base
    assert "distribution_version'] | int) >= 12" not in base
    assert "datasource_list: [ VMware, OVF, None ]" in configure
    assert '"--extra-vars", "enable_cloudinit=true"' in debian_11
    assert playbook.index("- base") < playbook.index("- seal")
