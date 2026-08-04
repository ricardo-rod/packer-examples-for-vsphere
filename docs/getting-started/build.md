---
icon: octicons/play-24
---

# Build the Images

## Using the Build Script

### Interactive Mode

1. Start a build by running the build script (`./build.sh`).

      This example will look for the configuration files in the `config` directory.

      ```shell
      ./build.sh
      ```

       The script displays a menu to initialize a virtual machine image build(s).

       The builds are supported by a JSON configuration file (`project.json`) that includes the details for each guest operating system.

2. Select a guest operating system.

      ```shell
      Select a guest operating system:

      1: Linux
      2: Windows

      Enter q to quit or i for info.
      ```

3. Select a distribution (or edition).

      ```shell
      Select a Linux distribution:

      1: AlmaLinux OS
      2: CentOS
      3: Debian
      4: Fedora Server
      5: Oracle Linux
      6: Red Hat Enterprise Linux
      7: Rocky Linux
      8: SUSE Linux Enterprise Server
      9: Ubuntu Server
      10: VMware Photon OS

      Enter b to go back, or q to quit.
      ```

4. Select a version.

      ```shell
      Select a version:

      1: Ubuntu Server 24.04 LTS
      2: Ubuntu Server 22.04 LTS
      3: Ubuntu Server 20.04 LTS

      Enter b to go back, or q to quit.
      ```

5. The build will start.

      ```shell
      Building a Ubuntu Server 24.04 LTS virtual machine image for VMware vSphere...

      Initializing HashiCorp Packer and required plugins...
      Starting the build of Ubuntu Server 24.04 LTS...
      vsphere-iso.linux-ubuntu: output will be in this color.
      ```

#### Demo

![](../assets/images/build.gif)


### Command-Line Mode

You can also run the build script using command-line options to specify the operating system, distribution, version, and edition, allowing for non-interactive builds. This is useful for automation or scripting purposes.

#### Examples:

- Build an Ubuntu Server 24.04 LTS image:

```shell
./build.sh --os "Linux" --dist "Ubuntu Server" --version "24.04 LTS" --auto-continue
```

???+ note "Info"
    This will start the build process for Ubuntu Server 24.04 LTS without any user prompts.

- Build a Windows Server 2022 Standard edition image:

```
./build.sh --os "Windows" --dist "Windows Server" --version "2022" --edition "Standard" --auto-continue
```

## Build Script Options

You can use the following options with the script.

| Option            | Short Form     | Description                                                     |
| ----------------- | -------------- | --------------------------------------------------------------- |
| `--help`          | `-h`, `-H`     | Display the help.                                               |
| `--deps`          | `-d`, `-D`     | Run a dependency check before running a build.                  |
| `--json`          | `-j`, `-J`     | Override the default JSON configuration file.                   |
| `--show`          | `-s`, `-S`     | Display the command that the script uses to initialize a build. |
| `--os`            |                | Specify the operating system (`Linux` or `Windows`).            |
| `--dist`          |                | Specify the distribution (e.g., `Ubuntu Server`).               |
| `--version`       |                | Specify the version of the distribution.                        |
| `--edition`       |                | Specify the edition if applicable (e.g., `Standard`).           |
| `--auto-continue` |                | Automatically continue without user prompts.                    |

## Centralized Packer State

Operational state is stored under `/srv/iac/packer` by default:

| State | Environment variable | Default |
| ----- | -------------------- | ------- |
| Artifacts | `PACKER_ARTIFACTS_DIR` | `/srv/iac/packer/data/artifacts` |
| Manifests | `PACKER_MANIFESTS_DIR` | `/srv/iac/packer/data/manifests` |
| Logs | `PACKER_LOG_PATH` | `/srv/iac/packer/data/logs/packer.log` |
| Cache | `PACKER_CACHE_DIR` | `/srv/iac/packer/data/cache` |
| Runtime | `TMPDIR` | `/srv/iac/packer/runtime` |
| Configuration | `PACKER_CONFIG_DIR` | `/srv/iac/packer/config` |

For each path, precedence is command-line option, environment variable, project configuration,
then the default. Project configuration is a JSON file selected with `--project-config` or
`PACKER_STATE_PROJECT_CONFIG` and has this shape:

```json
{
  "paths": {
    "artifacts": "/var/lib/packer/artifacts",
    "manifests": "/var/lib/packer/manifests"
  }
}
```

Use `scripts/packer-state resolve` to inspect effective paths. Use
`scripts/packer-state evaluate --provision` to create and write-probe the effective tree. These
commands always return a JSON success or error envelope.

## Candidate and Golden Lifecycle

Every supported build creates an immutable inventory candidate. The wrapper generates one UTC
timestamp and one collision-resistant run ID for the complete Packer process:

```text
<existing-base-name>-candidate-<YYYYMMDDTHHMMSSZ>-<run-id>
```

The stable consumer name is `<existing-base-name>-golden`. Packer `-force` may be used while building
the uniquely named candidate, so a deliberate retry can replace only that exact timestamp and run-ID
identity. Golden is cloned from the exact candidate that passed validation; promotion never rebuilds
or replaces golden with Packer, and `scripts/promote-template` never invokes Packer `-force`. Do not
set `packer_build_timestamp` or `packer_run_id` in a `.pkrvars.hcl` file because `-var-file` values
would override the wrapper-generated `PKR_VAR_*` values.

For deterministic offline testing, set `PACKER_BUILD_TIMESTAMP` and `PACKER_RUN_ID` before invoking
`scripts/packer-run`. Production runs should normally let the wrapper generate both values.

### Validate a candidate

1. Complete the Packer build and record its exact candidate name.
2. Clone that exact candidate to `<candidate>-validation` and boot it with deployment metadata.
3. Prove first boot completed, operational access works, and the build credentials are rejected.
4. Power off and remove the disposable clone after publishing the external validation evidence.

The evidence file must be canonical compact JSON with a trailing newline, owned by the invoking user,
mode `0600`, and stored at an absolute normalized path. It has this exact schema; timestamps use UTC
`YYYYMMDDTHHMMSSZ` values. `validated_at` must be later than the candidate build timestamp, not in the
future, and no more than one hour old according to promotion's current UTC clock:

```json
{"artifact_identity":{"bios_uuid":"42000000-0000-0000-0000-000000000001","instance_uuid":"50000000-0000-0000-0000-000000000001","moref":"vm-101"},"candidate":"linux-ubuntu-24.04-candidate-20260803T120000Z-run-alpha-01","candidate_build_timestamp":"20260803T120000Z","checks":{"build_credentials_rejected":true,"first_boot_completed":true,"operational_access_confirmed":true},"golden":"linux-ubuntu-24.04-golden","run_id":"run-alpha-01","schema_version":1,"validated_at":"20260803T123000Z","validation_clone":"linux-ubuntu-24.04-candidate-20260803T120000Z-run-alpha-01-validation","validation_type":"external-disposable-clone-first-boot"}
```

An in-guest sealing marker is diagnostic only and cannot replace this external disposable-clone
record.
The `artifact_identity` values must come from the exact candidate's pre-validation
`govc vm.info -json` output. Promotion queries the current candidate again before mutation, so replacing a
same-name candidate invalidates prior evidence.
Every evidence path component must be owned by root or the invoking user and must not be group/other
writable; symlinks are rejected during descriptor-relative traversal. The final regular file must be
owned by the invoking user with exact mode `0600` and at most 16 KiB. A bounded
`--max-evidence-age-seconds` override accepts only 300 through 86400 seconds.

Linux final sealing removes build and Ansible authorized keys and sudoers entries, removes both
identities from `sudo` and `wheel` when present, replaces their password hashes with a locked marker,
expires the accounts, and assigns a non-login shell. Missing accounts or groups are handled safely so
re-running the sealing command does not restore access.
Debian 11 and later install and configure the same VMware cloud-init bootstrap before sealing.
The Linux command verifies at least one shutdown mechanism before changing credentials. After
credential mutation starts, every exit requests poweroff through available systemd and non-systemd
fallbacks and records sealed or failed state. Software cannot mathematically guarantee physical
poweroff, so disposable-clone validation and promotion evidence remain mandatory.
Windows final sealing clears Winlogon autologon identity and password values and removes known
Panther, UnattendGC, Sysprep, and temporary answer-file/setup-log locations before generalization.
Packer hands final Windows sealing to a restricted SYSTEM scheduled task. Successful Sysprep owns the
single shutdown request; forced shutdown is only a pre-scheduling failure fallback. The WinRM
disconnect timing still requires proof in a controlled image build.

### Promote a validated candidate

Promotion currently supports vSphere VM Templates in inventory, not Content Library items. Export
the standard credential-free `GOVC_URL` plus `GOVC_USERNAME` and `GOVC_PASSWORD` environment
variables. Credentials remain in the environment and must not be placed in arguments or logs.

Always prove the exact plan first:

```shell
scripts/promote-template \
    linux-ubuntu-24.04-candidate-20260803T120000Z-run-alpha-01 \
    --validation-evidence /secure/validation/run-alpha-01.json \
    --dry-run
```

After the dry-run JSON names the expected candidate, golden, and previous golden, run the same
command without `--dry-run`. The command validates the candidate-bound evidence before resolving
`govc`, clones the candidate to a unique temporary target, verifies
the clone, marks it as a template, rotates an existing golden, and then renames the clone to golden.
It never deletes the candidate. Promotion provenance is atomically published when practical under
`$PACKER_MANIFESTS_DIR/promotions/`; use `--record-path` only with an absolute normalized path.

!!! warning

    vSphere clone and rename operations are separate API calls. Promotion is NOT atomic. Consumers
    can briefly observe no golden name between rotation and the final rename. Do not run concurrent
    promotions for the same base name.

### Roll back and retain history

The promotion command keeps the newly validated candidate and one
`<base>-golden-previous-<YYYYMMDDTHHMMSSZ>` template. Older previous templates are removed only after
the new golden has been verified. A cleanup failure is reported as `follow_up_required`; inspect the
exact inventory paths before deleting anything manually.

If promotion fails after rotating golden, the command makes one bounded attempt to restore the prior
golden and reports `rollback_status` as `succeeded` or `failed`. When rollback fails, STOP: do not
rerun promotion and do not delete the candidate, temporary target, or previous golden. Inspect exact
paths with `govc find` and `govc vm.info -json`, then restore the prior golden under a controlled
change. The provenance JSON records the candidate, run ID, promotion time, resulting golden,
previous golden, cleanup state, and rollback outcome without credentials.

## Build Directly with Packer

You can also start a build based on a specific source for some of the virtual machine images.

For example, if you simply want to build only Microsoft Windows Server 2022 Standard Core, run the
following:

Initialize the plugins:

```shell
scripts/packer-run -- init builds/windows/server/2022/.
```

Build the specific machine image:

```shell
scripts/packer-run -- build -force -on-error=ask \
    --only vsphere-iso.windows-server-standard-core \
    -var-file="config/build.pkrvars.hcl" \
    -var-file="config/common.pkrvars.hcl" \
    -var-file="config/vsphere.pkrvars.hcl" \
    builds/windows/server/2022
```

`scripts/packer-run` is the supported direct entry point. It provisions and verifies state before
Packer starts. Raw Packer commands are unsupported unless the same effective tree has already passed
`scripts/packer-state evaluate --provision` and the corresponding environment variables are set.

## Build with Environmental Variables

Use environment variables instead of providing sensitive credentials in clear-text files.

An environment variable will always take precedence over a configuration file value.

The `set-envvars.sh` script must be sourced from Bash so its exported variables remain available to
the build. Start Bash, source the script, and run the build in that same Bash session:

```shell
bash
. ./set-envvars.sh
./build.sh
```

Running `bash set-envvars.sh` alone does not populate the calling shell because its exports disappear
when that child Bash process exits. Do not source this Bash-only script from zsh or another shell.
---

???+ note "Content Library"

    Some existing configurations transfer machine image artifacts to a [vSphere Content Library][vsphere-content-library]
    as an OVF template and destroy the temporary machine image. [^1] The candidate-to-golden
    promotion workflow does not support those items. Configure inventory VM Template output when
    using lifecycle promotion.

    If an item of the same name exists in the target content library, Packer will update the
    existing item with the new version of OVF template.

the VMware vSphere [product documentation][vsphere-tpm] for requirements and pre-requisites. The
Microsoft Windows 11 machine image is not transferred to the content library by default. It is **not
supported** to clone an encrypted virtual machine to the content library as an OVF Template. You can
adjust the common content library settings to use VM Templates.

[//]: Links
[vsphere-tpm]: https://docs.vmware.com/en/VMware-vSphere/7.0/com.vmware.vsphere.vm_admin.doc/GUID-4DBF65A4-4BA0-4667-9725-AE9F047DE00A.html
