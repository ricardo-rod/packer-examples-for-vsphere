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
TERRAFORM_METADATA = REPO_ROOT / "terraform/vsphere-virtual-machine/template-linux-cloud-init/metadata.yml"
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


def render_metadata(**values):
    expression = (
        f"jsonencode(yamldecode(templatefile({json.dumps(str(TERRAFORM_METADATA))}, "
        f"{json.dumps(values)})))"
    )
    with tempfile.TemporaryDirectory() as fixture:
        result = terraform_console(expression, fixture)
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads(json.loads(result.stdout))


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
        self.assertIn("-candidate-${local.candidate_id}", build)
        self.assertIn("common_template_conversion     = true", example)
        self.assertIn("common_content_library_enabled = false", example)

    def test_cloud_init_runtime_profile_is_not_installed_by_kickstart(self):
        variables = PACKER_VARIABLES.read_text()
        packages = KICKSTART.read_text().split("%packages", 1)[1].split("%end", 1)[0]
        self.assertIn("condition     = var.vm_guest_os_cloudinit", variables)
        self.assertIn("vm_guest_os_cloudinit = true", PACKER_EXAMPLE.read_text())
        self.assertNotIn("\ncloud-init\n", packages)

    def test_build_key_bootstraps_the_ssh_communicator(self):
        build = PACKER_BUILD.read_text()
        variables = PACKER_VARIABLES.read_text()
        kickstart = KICKSTART.read_text()
        self.assertIn("build_key                = var.build_key", build)
        self.assertIn('sshkey --username=${build_username} "${build_key}"', kickstart)
        self.assertIn('variable "build_private_key_file"', variables)
        self.assertIn('default     = "~/.ssh/id_ansible"', variables)
        self.assertIn(
            "ssh_private_key_file = pathexpand(var.build_private_key_file)", build
        )
        self.assertNotIn("ssh_password", build)
        self.assertNotIn("PasswordAuthentication yes", kickstart)
        self.assertNotIn("01-packer-bootstrap.conf", kickstart)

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

    def test_actual_metadata_renders_dual_stack_network_data(self):
        metadata = render_metadata(
            vm_name="rhel10-cloudinit-proof-04cf578b",
            vm_network_device="ens33",
            vm_ipv4_cidr="172.30.240.8/22",
            vm_ipv4_gateway="172.30.240.1",
            vm_ipv6_cidr="2801:184:f:c900::fea8/64",
            vm_ipv6_gateway="fe80::1",
        )

        self.assertEqual("rhel10-cloudinit-proof-04cf578b", metadata["instance-id"])
        self.assertEqual("rhel10-cloudinit-proof-04cf578b", metadata["local-hostname"])
        network = metadata["network"]["ethernets"]["ens33"]
        self.assertEqual(
            ["172.30.240.8/22", "2801:184:f:c900::fea8/64"],
            network["addresses"],
        )
        self.assertEqual(
            [
                {"to": "0.0.0.0/0", "via": "172.30.240.1"},
                {"to": "::/0", "via": "fe80::1"},
            ],
            network["routes"],
        )
        self.assertNotIn("gateway4", network)
        self.assertNotIn("gateway6", network)

    def test_actual_username_validation_rejects_reserved_accounts(self):
        self.assertTrue(evaluate_validation("definitive_username", "release-admin"))
        for username in ("root", "packer", "ansible"):
            with self.subTest(username=username):
                self.assertFalse(evaluate_validation("definitive_username", username))

    def test_bootstrap_accounts_have_no_cloud_init_cleanup(self):
        sources = TERRAFORM_MAIN.read_text() + USERDATA.read_text()
        self.assertNotRegex(sources, r"(?i)(userdel|deluser|runcmd|bootcmd)")
        build = PACKER_BUILD.read_text()
        self.assertIn("ssh_username         = var.build_username", build)
        self.assertIn('"--extra-vars", "ansible_username=${var.ansible_username}"', build)


if __name__ == "__main__":
    unittest.main()
