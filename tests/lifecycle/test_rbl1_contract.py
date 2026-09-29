import base64
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
PACKER_BUILD = REPO_ROOT / "builds/linux/rhel/10/linux-rhel.pkr.hcl"
PACKER_VARIABLES = REPO_ROOT / "builds/linux/rhel/10/variables.pkr.hcl"
PACKER_EXAMPLE = REPO_ROOT / "builds/linux/rhel/10/linux-rhel.pkrvars.hcl.example"
KICKSTART = REPO_ROOT / "builds/linux/rhel/10/data/ks.pkrtpl.hcl"
TERRAFORM_MAIN = REPO_ROOT / "terraform/vsphere-virtual-machine/template-linux-cloud-init/main.tf"
TERRAFORM_VARIABLES = REPO_ROOT / "terraform/vsphere-virtual-machine/template-linux-cloud-init/variables.tf"
USERDATA = REPO_ROOT / "terraform/vsphere-virtual-machine/template-linux-cloud-init/userdata.yml"
TRUSTED_PUBLIC_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyReplaceWithIdAnsiblePub "
    "ansible@example.com"
)


def terraform_console(expression, cwd):
    return subprocess.run(
        ["terraform", "console"],
        cwd=cwd,
        input=f"{expression}\n",
        text=True,
        capture_output=True,
        check=False,
    )


def render_userdata(username, public_key):
    arguments = json.dumps(
        {
            "definitive_username": username,
            "definitive_ssh_public_key": public_key,
        }
    )
    expression = f"base64encode(templatefile({json.dumps(str(USERDATA))}, {arguments}))"
    with tempfile.TemporaryDirectory() as fixture:
        result = terraform_console(expression, fixture)
    if result.returncode:
        raise AssertionError(result.stderr)
    return base64.b64decode(json.loads(result.stdout)).decode()


def evaluate_validation(variable_name, value):
    source = TERRAFORM_VARIABLES.read_text()
    block_start = source.index(f'variable "{variable_name}"')
    block_end = source.index("\nvariable ", block_start + 1)
    block = source[block_start:block_end]
    condition_start = block.index("condition =") + len("condition =")
    condition_end = block.index("\n    error_message", condition_start)
    condition = " ".join(
        line.strip() for line in block[condition_start:condition_end].strip().splitlines()
    )
    expression = condition.replace(f"var.{variable_name}", json.dumps(value))
    with tempfile.TemporaryDirectory() as fixture:
        result = terraform_console(expression, fixture)
    if result.returncode:
        raise AssertionError(result.stderr)
    return result.stdout.strip() == "true"


class RBL1ContractTests(unittest.TestCase):
    def test_candidate_uses_uuid_and_manual_template_output(self):
        build = PACKER_BUILD.read_text()
        example = PACKER_EXAMPLE.read_text()
        self.assertIn("candidate_id      = uuidv4()", build)
        self.assertIn("-candidate-${local.candidate_id}-", build)
        self.assertIn("common_template_conversion     = true", example)
        self.assertIn("common_content_library_enabled = false", example)

    def test_kickstart_requires_and_installs_cloud_init(self):
        variables = PACKER_VARIABLES.read_text()
        packages = KICKSTART.read_text().split("%packages", 1)[1].split("%end", 1)[0]
        self.assertIn("condition     = var.vm_guest_os_cloudinit", variables)
        self.assertIn("vm_guest_os_cloudinit = true", PACKER_EXAMPLE.read_text())
        self.assertIn("\ncloud-init\n", packages)

    def test_actual_template_renders_parseable_structured_cloud_config(self):
        rendered = render_userdata("release-admin", TRUSTED_PUBLIC_KEY)
        header, document = rendered.split("\n", 1)
        cloud_config = json.loads(document)
        self.assertEqual("#cloud-config", header)
        self.assertEqual(
            {
                "name": "release-admin",
                "primary_group": "release-admin",
                "groups": ["wheel"],
                "shell": "/bin/bash",
                "sudo": "ALL=(ALL) NOPASSWD:ALL",
                "lock_passwd": True,
                "ssh_authorized_keys": [TRUSTED_PUBLIC_KEY],
            },
            cloud_config["users"][0],
        )
        self.assertNotIn("runcmd", cloud_config)
        self.assertNotIn("bootcmd", cloud_config)

    def test_structural_encoding_preserves_untrusted_values_as_data(self):
        username = 'release-admin\nruncmd: ["userdel packer"]'
        public_key = 'ssh-ed25519 AAAA"\n- userdel ansible'
        document = render_userdata(username, public_key).split("\n", 1)[1]
        user = json.loads(document)["users"][0]
        self.assertEqual(username, user["name"])
        self.assertEqual(public_key, user["ssh_authorized_keys"][0])

    def test_actual_username_validation_rejects_reserved_accounts(self):
        self.assertTrue(evaluate_validation("definitive_username", "release-admin"))
        for username in ("root", "packer", "ansible"):
            with self.subTest(username=username):
                self.assertFalse(evaluate_validation("definitive_username", username))

    def test_bootstrap_accounts_have_no_cloud_init_cleanup(self):
        sources = TERRAFORM_MAIN.read_text() + USERDATA.read_text()
        self.assertNotRegex(sources, r"(?i)(userdel|deluser|runcmd|bootcmd)")
        build = PACKER_BUILD.read_text()
        self.assertIn("ssh_username       = var.build_username", build)
        self.assertIn('"--extra-vars", "ansible_username=${var.ansible_username}"', build)


if __name__ == "__main__":
    unittest.main()
