import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts/promote-golden"
FOLDER = "/dc/vm/templates"
SELECTED = "rhel10-candidate-11111111-1111-1111-1111-111111111111"
OLDER = "rhel10-candidate-22222222-2222-2222-2222-222222222222"
GOLDEN = "rhel10-golden"

FAKE_GOVC = r'''#!/usr/bin/env python3
import fnmatch
import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parent
state_path = root / "state.json"
log_path = root / "calls.log"
state = json.loads(state_path.read_text())
args = sys.argv[1:]
with log_path.open("a") as log:
    log.write(" ".join(args) + "\n")

def save():
    state_path.write_text(json.dumps(state))

def obj(ref):
    matches = [item for item in state["objects"] if item["ref"] == ref]
    if len(matches) != 1:
        print(f"not found: {ref}", file=sys.stderr)
        sys.exit(1)
    return matches[0]

if args[0] == "find":
    folder = args[args.index("-i") + 1]
    pattern = args[args.index("-name") + 1]
    if state.get("fail_collision_lookup") and ".staging-" in pattern:
        print("simulated inventory failure", file=sys.stderr)
        sys.exit(1)
    staging_is_golden = any(
        item["ref"] == "VirtualMachine:staging" and item["name"] == "rhel10-golden"
        for item in state["objects"]
    )
    if state.get("wrong_golden_lookup") and pattern == "rhel10-golden" and staging_is_golden:
        print("VirtualMachine:golden")
    else:
        for item in state["objects"]:
            if item["folder"] == folder and fnmatch.fnmatchcase(item["name"], pattern):
                print(item["ref"])
elif args[:2] == ["object.collect", "-s"]:
    item = obj(args[2])
    staging_is_golden = any(
        candidate["ref"] == "VirtualMachine:staging"
        and candidate["name"] == "rhel10-golden"
        for candidate in state["objects"]
    )
    reported_name = item["name"]
    if (
        state.get("wrong_golden_lookup")
        and item["ref"] == "VirtualMachine:golden"
        and staging_is_golden
    ):
        reported_name = "rhel10-golden"
    template = item["template"]
    if (
        state.get("invalidate_promoted")
        and item["ref"] == "VirtualMachine:staging"
        and item["name"] == "rhel10-golden"
    ):
        template = False
    values = {
        "runtime.powerState": item["power"],
        "config.template": str(template).lower(),
        "name": reported_name,
    }
    print(values[args[3]])
elif args[0] == "vm.clone":
    source = obj(args[args.index("-vm") + 1])
    folder = args[args.index("-folder") + 1]
    name = args[-1]
    with log_path.open("a") as log:
        log.write(f"MUTATE clone {source['ref']} {name}\n")
    state["objects"].append({
        "ref": "VirtualMachine:staging", "name": name, "folder": folder,
        "power": "poweredOff", "template": True,
    })
    save()
elif args[0] == "object.rename":
    item = obj(args[1])
    with log_path.open("a") as log:
        log.write(f"MUTATE rename {item['ref']} {args[2]}\n")
    item["name"] = args[2]
    save()
elif args[0] == "vm.destroy":
    item = obj(args[1])
    with log_path.open("a") as log:
        log.write(f"MUTATE destroy {item['ref']} {item['name']}\n")
    state["objects"].remove(item)
    save()
else:
    print("unsupported fake govc call: " + " ".join(args), file=sys.stderr)
    sys.exit(2)
'''


def vm(ref, name, *, power="poweredOff", template=True):
    return {
        "ref": ref,
        "name": name,
        "folder": FOLDER,
        "power": power,
        "template": template,
    }


class PromoteGoldenTests(unittest.TestCase):
    def run_script(
        self,
        objects,
        *extra_args,
        candidate=SELECTED,
        folder=FOLDER,
        config=None,
    ):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        fixture_path = Path(fixture.name)
        fake = fixture_path / "govc"
        fake.write_text(textwrap.dedent(FAKE_GOVC))
        fake.chmod(0o755)
        state_path = fixture_path / "state.json"
        state_data = {"objects": objects}
        state_data.update(config or {})
        state_path.write_text(json.dumps(state_data))
        env = os.environ.copy()
        env["PATH"] = f"{fixture_path}:{env['PATH']}"
        result = subprocess.run(
            [str(SCRIPT), "--candidate", candidate, "--folder", folder, *extra_args],
            text=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=env,
            check=False,
        )
        calls_path = fixture_path / "calls.log"
        calls = calls_path.read_text().splitlines() if calls_path.exists() else []
        state = json.loads(state_path.read_text())
        return result, calls, state

    def test_help_succeeds_without_govc_and_documents_execution_contract(self):
        result = subprocess.run(
            ["/bin/bash", str(SCRIPT), "--help"],
            text=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env={"PATH": ""},
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("--candidate <prefix>-candidate-<UUID>", result.stdout)
        self.assertIn("--folder <inventory-folder>", result.stdout)
        self.assertIn("--golden <name>", result.stdout)
        self.assertIn("default is a dry-run", result.stdout)
        self.assertIn("no\nmutations are performed", result.stdout)
        self.assertIn("--apply explicitly to perform promotion and cleanup", result.stdout)
        self.assertIn("noninteractive", result.stdout)
        self.assertIn("GOVC_* environment variables", result.stdout)
        self.assertIn("Secret values are never printed", result.stdout)

    def test_dry_run_with_stdin_closed_preflights_without_mutation(self):
        result, calls, state = self.run_script(
            [vm("VirtualMachine:selected", SELECTED), vm("VirtualMachine:old", OLDER)]
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Dry-run complete; no mutations performed.", result.stdout)
        self.assertFalse(any(call.startswith("MUTATE ") for call in calls))
        self.assertTrue(any(call.startswith("object.collect") for call in calls))
        self.assertEqual({SELECTED, OLDER}, {item["name"] for item in state["objects"]})

    def test_invalid_candidate_name_is_rejected(self):
        result = subprocess.run(
            [str(SCRIPT), "--candidate", "rhel10-candidate-latest", "--folder", FOLDER],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("<prefix>-candidate-<UUID>", result.stderr)

    def test_glob_metacharacters_are_rejected_before_inventory(self):
        cases = (
            {"candidate": SELECTED.replace("rhel10", "rhel*10")},
            {"folder": FOLDER + "?[x"},
        )
        for values in cases:
            with self.subTest(values=values):
                result, calls, _ = self.run_script([], **values)
                self.assertNotEqual(0, result.returncode)
                self.assertIn("glob metacharacters", result.stderr)
                self.assertEqual([], calls)

        result, calls, _ = self.run_script(
            [vm("VirtualMachine:selected", SELECTED)],
            "--golden",
            "rhel*[golden",
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("glob metacharacters", result.stderr)
        self.assertEqual([], calls)

    def test_failed_collision_lookup_aborts_before_mutation(self):
        result, calls, _ = self.run_script(
            [vm("VirtualMachine:selected", SELECTED)],
            "--apply",
            config={"fail_collision_lookup": True},
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("exact-name lookup failed", result.stderr)
        self.assertFalse(any(call.startswith("MUTATE ") for call in calls))

    def test_custom_golden_cannot_overlap_candidate_namespace(self):
        for golden in (SELECTED, OLDER):
            with self.subTest(golden=golden):
                result, calls, _ = self.run_script(
                    [vm("VirtualMachine:selected", SELECTED)],
                    "--golden",
                    golden,
                )
                self.assertNotEqual(0, result.returncode)
                self.assertIn("candidate namespace", result.stderr)
                self.assertEqual([], calls)

    def test_ineligible_source_fails_before_mutation(self):
        result, calls, _ = self.run_script(
            [vm("VirtualMachine:selected", SELECTED, power="poweredOn")], "--apply"
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("powered-off template", result.stderr)
        self.assertFalse(any(call.startswith("MUTATE ") for call in calls))

    def test_successful_apply_retains_selected_and_cleans_older_after_verification(self):
        result, calls, state = self.run_script(
            [vm("VirtualMachine:selected", SELECTED), vm("VirtualMachine:old", OLDER)],
            "--apply",
        )
        self.assertEqual(0, result.returncode, result.stderr)
        names = {item["name"] for item in state["objects"]}
        self.assertEqual({SELECTED, GOLDEN}, names)
        destroy_index = next(i for i, call in enumerate(calls) if call == "MUTATE destroy VirtualMachine:old " + OLDER)
        golden_rename_index = next(i for i, call in enumerate(calls) if call == "MUTATE rename VirtualMachine:staging " + GOLDEN)
        verification_index = next(
            i for i, call in enumerate(calls)
            if i > golden_rename_index and call == "object.collect -s VirtualMachine:staging config.template"
        )
        self.assertLess(verification_index, destroy_index)
        self.assertNotIn("MUTATE destroy VirtualMachine:selected " + SELECTED, calls)
        self.assertIn(f"retained candidate {SELECTED}; stable golden {GOLDEN}", result.stdout)

    def test_existing_golden_backup_is_removed_last(self):
        result, calls, state = self.run_script(
            [
                vm("VirtualMachine:selected", SELECTED),
                vm("VirtualMachine:old", OLDER),
                vm("VirtualMachine:golden", GOLDEN),
            ],
            "--apply",
        )
        self.assertEqual(0, result.returncode, result.stderr)
        mutations = [call for call in calls if call.startswith("MUTATE ")]
        self.assertTrue(
            mutations[-1].startswith(
                "MUTATE destroy VirtualMachine:golden rhel10-golden.backup-"
            )
        )
        self.assertEqual({SELECTED, GOLDEN}, {item["name"] for item in state["objects"]})

    def test_post_rename_ineligibility_restores_old_golden(self):
        result, calls, state = self.run_script(
            [
                vm("VirtualMachine:selected", SELECTED),
                vm("VirtualMachine:old", OLDER),
                vm("VirtualMachine:golden", GOLDEN),
            ],
            "--apply",
            config={"invalidate_promoted": True},
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("Old golden restored.", result.stderr)
        objects = {item["ref"]: item for item in state["objects"]}
        self.assertEqual(GOLDEN, objects["VirtualMachine:golden"]["name"])
        self.assertIn(".staging-", objects["VirtualMachine:staging"]["name"])
        self.assertFalse(any(call.startswith("MUTATE destroy") for call in calls))

    def test_wrong_exact_golden_moref_rolls_back_before_deletion(self):
        result, calls, state = self.run_script(
            [
                vm("VirtualMachine:selected", SELECTED),
                vm("VirtualMachine:old", OLDER),
                vm("VirtualMachine:golden", GOLDEN),
            ],
            "--apply",
            config={"wrong_golden_lookup": True},
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("exact-name/MoRef verification failed", result.stderr)
        objects = {item["ref"]: item for item in state["objects"]}
        self.assertEqual(GOLDEN, objects["VirtualMachine:golden"]["name"])
        self.assertFalse(any(call.startswith("MUTATE destroy") for call in calls))

    def test_ineligible_cleanup_sibling_aborts_before_clone(self):
        result, calls, _ = self.run_script(
            [
                vm("VirtualMachine:selected", SELECTED),
                vm("VirtualMachine:old", OLDER, template=False),
            ],
            "--apply",
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("candidate sibling", result.stderr)
        self.assertFalse(any(call.startswith("MUTATE ") for call in calls))

    def test_selected_candidate_is_never_destroyed(self):
        result, calls, _ = self.run_script(
            [vm("VirtualMachine:selected", SELECTED), vm("VirtualMachine:old", OLDER)],
            "--apply",
        )
        self.assertEqual(0, result.returncode, result.stderr)
        destroyed_refs = [call.split()[2] for call in calls if call.startswith("MUTATE destroy")]
        self.assertNotIn("VirtualMachine:selected", destroyed_refs)


if __name__ == "__main__":
    unittest.main()
