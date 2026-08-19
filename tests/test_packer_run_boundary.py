from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "scripts/packer-run"


@pytest.fixture
def boundary_checkout(tmp_path: Path) -> dict[str, object]:
    checkout = tmp_path / "checkout"
    scripts = checkout / "scripts"
    scripts.mkdir(parents=True)
    wrapper = scripts / "packer-run"
    shutil.copy2(RUN, wrapper)

    state_marker = checkout / "state-called.json"
    packer_marker = checkout / "packer-called.json"
    fake_state = scripts / "packer-state"
    fake_state.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib, sys\n"
        "pathlib.Path(os.environ['STATE_MARKER']).write_text(json.dumps(sys.argv[1:]))\n"
        "print(json.dumps({'ok': True, 'result': {'environment': {}}}))\n"
    )
    fake_state.chmod(0o755)

    bin_dir = checkout / "bin"
    bin_dir.mkdir()
    fake_packer = bin_dir / "packer"
    fake_packer.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, pathlib, sys\n"
        "pathlib.Path(os.environ['PACKER_MARKER']).write_text(json.dumps(sys.argv[1:]))\n"
    )
    fake_packer.chmod(0o755)

    blocked = checkout / "builds/linux/debian/11"
    safe = checkout / "builds/linux/debian/12"
    blocked.mkdir(parents=True)
    safe.mkdir(parents=True)
    blocked_file = blocked / "linux-debian.pkr.hcl"
    safe_file = safe / "linux-debian.pkr.hcl"
    blocked_file.write_text("blocked")
    safe_file.write_text("safe")
    (blocked / "descendant").mkdir()
    alias = checkout / "debian-eleven-alias"
    alias.symlink_to(blocked, target_is_directory=True)
    loop = checkout / "unresolvable-loop"
    loop.symlink_to(loop)

    environment = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "STATE_MARKER": str(state_marker),
        "PACKER_MARKER": str(packer_marker),
        "PACKER_BUILD_TIMESTAMP": "20260809T010000Z",
        "PACKER_RUN_ID": "boundary-test",
    }
    return {
        "root": checkout,
        "wrapper": wrapper,
        "blocked": blocked,
        "blocked_file": blocked_file,
        "safe": safe,
        "safe_file": safe_file,
        "alias": alias,
        "loop": loop,
        "state_marker": state_marker,
        "packer_marker": packer_marker,
        "environment": environment,
    }


def invoke(
    checkout: dict[str, object], arguments: list[str], *, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    root = checkout["root"]
    assert isinstance(root, Path)
    wrapper = checkout["wrapper"]
    environment = checkout["environment"]
    assert isinstance(wrapper, Path)
    assert isinstance(environment, dict)
    return subprocess.run(
        [str(wrapper), "--", *arguments],
        cwd=root if cwd is None else cwd,
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )


def assert_rejected_before_children(
    checkout: dict[str, object], arguments: list[str], *, cwd: Path | None = None
) -> None:
    state_marker = checkout["state_marker"]
    packer_marker = checkout["packer_marker"]
    assert isinstance(state_marker, Path)
    assert isinstance(packer_marker, Path)
    result = invoke(checkout, arguments, cwd=cwd)
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == "Packer operation rejected by repository path policy\n"
    assert not state_marker.exists()
    assert not packer_marker.exists()


def test_all_operations_and_canonical_aliases_are_blocked_before_children(
    boundary_checkout: dict[str, object],
) -> None:
    root = boundary_checkout["root"]
    blocked = boundary_checkout["blocked"]
    blocked_file = boundary_checkout["blocked_file"]
    safe = boundary_checkout["safe"]
    safe_file = boundary_checkout["safe_file"]
    alias = boundary_checkout["alias"]
    assert all(
        isinstance(path, Path)
        for path in (root, blocked, blocked_file, safe, safe_file, alias)
    )

    cases = [
        (["init", str(blocked)], root),
        (["validate", "builds/linux/debian/12/../11"], root),
        (["inspect", str(alias)], root),
        (["build", str(blocked_file)], root),
        (["fmt", "."], blocked),
        (["console", "-var-file", str(blocked_file), str(safe)], root),
        (["fix", str(blocked_file)], root),
        (["hcl2_upgrade", str(blocked_file)], root),
        (["init", str(blocked / "missing-template")], root),
        (
            [
                "validate",
                f"-var-file={blocked / 'missing-vars.pkrvars.hcl'}",
                str(safe),
            ],
            root,
        ),
        (
            [
                "validate",
                "-var-file",
                str(blocked / "missing-vars.pkrvars.hcl"),
                str(safe),
            ],
            root,
        ),
        (
            [
                f"-var-file={blocked / 'missing-vars.pkrvars.hcl'}",
                "validate",
                str(safe),
            ],
            root,
        ),
        (
            [
                "hcl2_upgrade",
                f"-output-file={blocked / 'missing-output.pkr.hcl'}",
                str(safe_file),
            ],
            root,
        ),
        (
            [
                "hcl2_upgrade",
                "-output-file",
                str(blocked / "missing-output.pkr.hcl"),
                str(safe_file),
            ],
            root,
        ),
        (
            [
                f"-output-file={blocked / 'missing-output.pkr.hcl'}",
                "hcl2_upgrade",
                str(safe_file),
            ],
            root,
        ),
        (["inspect", str(alias / "missing-descendant")], root),
        ([f"-chdir={blocked}", "build", "."], root),
        (["-chdir=builds/linux/debian/12/../11", "inspect", "."], root),
        ([f"-chdir={alias}", "validate", "."], root),
        ([f"-chdir={blocked / 'descendant'}", "version"], root),
    ]
    for arguments, cwd in cases:
        assert_rejected_before_children(boundary_checkout, arguments, cwd=cwd)


def test_every_chdir_form_fails_before_children(
    boundary_checkout: dict[str, object],
) -> None:
    root = boundary_checkout["root"]
    safe = boundary_checkout["safe"]
    loop = boundary_checkout["loop"]
    assert all(isinstance(path, Path) for path in (root, safe, loop))
    cases = [
        ["-chdir=", "build", "."],
        ["-chdir", str(safe), "build", "."],
        [f"-chdir={safe}", "inspect", "."],
        [f"-chdir={safe}", f"-chdir={root}", "build", "."],
        [f"-chdir={root / 'missing'}", "build", "."],
        [f"-chdir={loop}", "build", "."],
        ["--chdir", str(safe), "build", "."],
    ]
    for arguments in cases:
        assert_rejected_before_children(boundary_checkout, arguments, cwd=root)


def test_malformed_path_options_fail_independently_before_children(
    boundary_checkout: dict[str, object],
) -> None:
    root = boundary_checkout["root"]
    safe_file = boundary_checkout["safe_file"]
    assert isinstance(root, Path)
    assert isinstance(safe_file, Path)
    cases = [
        ["validate", "-var-file"],
        ["validate", "-var-file="],
        ["validate", "-var-file", ""],
        ["validate", "-var-file", "-syntax-only", str(safe_file)],
        ["-var-file=", "validate", str(safe_file)],
        ["-var-file", "", "validate", str(safe_file)],
        ["hcl2_upgrade", "-output-file"],
        ["hcl2_upgrade", "-output-file="],
        ["hcl2_upgrade", "-output-file", ""],
        ["validate", f"-var-file={safe_file}", "-var-file"],
        ["hcl2_upgrade", f"-output-file={safe_file}", "-output-file="],
    ]
    for arguments in cases:
        assert_rejected_before_children(boundary_checkout, arguments, cwd=root)


def test_permission_unresolvable_and_path_type_ambiguity_fail_before_children(
    boundary_checkout: dict[str, object],
) -> None:
    root = boundary_checkout["root"]
    loop = boundary_checkout["loop"]
    assert isinstance(root, Path)
    assert isinstance(loop, Path)
    regular_prefix = root / "regular-prefix"
    regular_prefix.write_text("not a directory")
    inaccessible = root / "inaccessible"
    inaccessible.mkdir()
    inaccessible.chmod(0)
    try:
        assert_rejected_before_children(
            boundary_checkout, ["inspect", str(loop / "missing")], cwd=root
        )
        assert_rejected_before_children(
            boundary_checkout,
            ["validate", str(regular_prefix / "missing")],
            cwd=root,
        )
        assert_rejected_before_children(
            boundary_checkout,
            ["build", str(inaccessible / "missing")],
            cwd=root,
        )
    finally:
        inaccessible.chmod(0o700)


def test_rejection_does_not_disclose_paths_or_unrelated_values(
    boundary_checkout: dict[str, object],
) -> None:
    root = boundary_checkout["root"]
    blocked = boundary_checkout["blocked"]
    assert isinstance(root, Path)
    assert isinstance(blocked, Path)
    canary = "do-not-log-this-value"
    result = invoke(
        boundary_checkout,
        ["build", "-var", f"password={canary}", str(blocked)],
        cwd=root,
    )
    assert result.returncode == 2
    assert canary not in result.stderr
    assert str(blocked) not in result.stderr


def test_safe_neighbors_and_unrelated_option_values_preserve_exact_argv(
    boundary_checkout: dict[str, object],
) -> None:
    root = boundary_checkout["root"]
    blocked = boundary_checkout["blocked"]
    safe = boundary_checkout["safe"]
    safe_file = boundary_checkout["safe_file"]
    state_marker = boundary_checkout["state_marker"]
    packer_marker = boundary_checkout["packer_marker"]
    assert all(
        isinstance(path, Path)
        for path in (root, blocked, safe, safe_file, state_marker, packer_marker)
    )

    calls = [
        ["init", str(safe)],
        ["validate", "builds/linux/debian/11/../12"],
        ["validate", "-var-file", str(safe_file), str(safe)],
        ["validate", f"-var-file={safe / 'missing-vars.pkrvars.hcl'}", str(safe)],
        [
            "hcl2_upgrade",
            "-output-file",
            str(safe / "missing-output.pkr.hcl"),
            str(safe_file),
        ],
        ["inspect", str(safe / "missing-template")],
        ["build", "-var", f"reference={blocked}", "-only", str(blocked), str(safe)],
        ["inspect", "missing-template-name"],
    ]
    for arguments in calls:
        state_marker.unlink(missing_ok=True)
        packer_marker.unlink(missing_ok=True)
        result = invoke(boundary_checkout, arguments, cwd=root)
        assert result.returncode == 0, result.stderr
        assert state_marker.exists()
        assert json.loads(packer_marker.read_text()) == arguments
