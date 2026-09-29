import re
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
PLAYBOOK = REPO_ROOT / "ansible/rhel10-prove-and-revoke.yml"
TASK_HEADER = re.compile(r"^    - name: (.+)$", re.MULTILINE)


def parsed_tasks():
    source = PLAYBOOK.read_text()
    matches = list(TASK_HEADER.finditer(source))
    return [
        (match.group(1), source[match.start() : matches[index + 1].start()])
        for index, match in enumerate(matches)
        if index + 1 < len(matches)
    ] + ([(matches[-1].group(1), source[matches[-1].start() :])] if matches else [])


class RBL2ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = PLAYBOOK.read_text()
        cls.tasks = parsed_tasks()
        cls.names = [name for name, _ in cls.tasks]
        cls.task_bodies = dict(cls.tasks)

    def test_proofs_precede_every_destructive_task_in_required_order(self):
        required_order = [
            "Prove cloud-init reached successful terminal state",
            "Read the SSH connection identity",
            "Prove the expected definitive SSH identity",
            "Prove passwordless sudo works",
            "Prove VMware Tools service is active",
            "Capture host SSH public-key fingerprints",
            "Remove bootstrap accounts and their home directories",
            "Remove bootstrap sudoers fragments",
        ]
        positions = [self.names.index(name) for name in required_order]
        self.assertEqual(sorted(positions), positions)
        self.assertIn("any_errors_fatal: true", self.source)
        proof_region = self.source[: self.source.index(required_order[-2])]
        self.assertNotIn("ignore_errors:", proof_region)
        self.assertNotIn("rescue:", self.source)
        self.assertNotIn("always:", self.source)

    def test_cloud_init_proof_requires_successful_terminal_state(self):
        task = self.task_bodies["Prove cloud-init reached successful terminal state"]
        self.assertIn("cloud-init", task)
        self.assertIn("--wait", task)
        self.assertIn("--long", task)
        self.assertIn("cloud_init_status.rc != 0", task)
        self.assertIn("^status: done$", task)

    def test_identity_and_health_proofs_are_explicit(self):
        identity = self.task_bodies["Prove the expected definitive SSH identity"]
        self.assertIn("ansible_user == expected_definitive_user", identity)
        self.assertIn("connection_identity.stdout == expected_definitive_user", identity)
        self.assertIn("['root', 'packer', 'ansible']", identity)

        sudo = self.task_bodies["Prove passwordless sudo works"]
        self.assertRegex(sudo, r"(?s)- sudo\s+- -n\s+- 'true'")

        tools = self.task_bodies["Prove VMware Tools service is active"]
        self.assertIn("is-active", tools)
        self.assertIn("vmtoolsd.service", tools)
        self.assertIn("!= 'active'", tools)

    def test_fingerprint_capture_cannot_expose_public_key_bodies(self):
        capture = self.task_bodies["Capture host SSH public-key fingerprints"]
        self.assertIn("ssh-keygen -lf", capture)
        self.assertIn("ssh_host_*_key.pub", capture)
        self.assertNotRegex(capture, r"ansible\.builtin\.(slurp|fetch)")
        self.assertNotRegex(capture, r"\b(cat|base64)\b")
        self.assertIn("stdout_lines | length == 0", capture)

    def test_revocation_is_narrow_and_postconditions_keep_connection_live(self):
        accounts = self.task_bodies[
            "Remove bootstrap accounts and their home directories"
        ]
        self.assertIn("ansible.builtin.user:", accounts)
        self.assertIn("state: absent", accounts)
        self.assertIn("remove: true", accounts)
        self.assertRegex(accounts, r"(?s)loop:\s+- packer\s+- ansible")

        sudoers = self.task_bodies["Remove bootstrap sudoers fragments"]
        self.assertIn('path: "/etc/sudoers.d/{{ item }}"', sudoers)
        self.assertRegex(sudoers, r"(?s)loop:\s+- packer\s+- ansible")

        absent_index = self.names.index("Verify bootstrap accounts are absent")
        live_index = self.names.index("Verify the definitive connection remains usable")
        self.assertGreater(absent_index, self.names.index("Remove bootstrap sudoers fragments"))
        self.assertGreater(live_index, absent_index)
        live = self.task_bodies["Verify the definitive connection remains usable"]
        self.assertIn("retained_connection_identity.rc != 0", live)
        self.assertIn("stdout != expected_definitive_user", live)


if __name__ == "__main__":
    unittest.main()
