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

The wrapper also creates a cryptographically random communicator password and matching SHA-512 crypt
hash for each invocation when both `PKR_VAR_build_password` and
`PKR_VAR_build_password_encrypted` are absent. The plaintext is passed to OpenSSL through standard
input, and both values exist only in the child Packer environment. They are never added to Packer
arguments, variable files, manifests, recovery records, state provisioning, or wrapper output. If
backward compatibility requires a caller-supplied pair, provide both variables; the wrapper validates
bounds, format, and the plaintext/hash match before Packer starts. Supplying only one or a mismatched
pair fails closed. Prefer automatic per-run generation and remove old assignments from local pkrvars.

### RHEL 10.2 installer boot

The RHEL 10.2 template waits 10 seconds for the EFI menu and appends a space before its kernel
arguments. HTTP-backed DHCP boots use `ip=dhcp rd.neednet=1` before the exact Packer Kickstart URL;
static boots retain one explicit static Dracut `ip=` argument and do not also enable DHCP. The storage
Kickstart binds `clearpart` and every physical partition or LVM PV to `vm_disk_device`, omits swap when
`vm_disk_use_swap` is false, and retains the configured layout and grow sizes otherwise. Validated
additional package names are sorted, deduplicated, and emitted in `%packages`.

These template corrections do not prove the live path. Before a diagnostic build, set
`common_http_ip` explicitly to a Packer-host address routable from the installer network; do not rely
on automatic interface selection. Capture the VM console plus Packer HTTP requests and Anaconda logs
so a subsequent failure can be placed before or after Kickstart retrieval. DHCP service health on the
selected network and the exact RHEL 10.2 ISO checksum remain external prerequisites that must be
verified independently. `common_ip_wait_timeout` remains 20 minutes; increasing it without boot,
HTTP, or Anaconda evidence would only delay diagnosis.

### Validate a candidate

The first supported runtime validation is RHEL 10.2 with DHCP. Static IP and vSphere CustomizeVM
validation remain pending; the validator rejects static flags and other image families rather than
claiming support that has not been proven.

For the approved RHEL 10.2 deployment, set `common_iso_datastore` to `vg90-isos`. The
`linux-rhel-10` catalog entry resolves `iso/linux/red-hat-enterprise-linux`,
`rhel-10.2-x86_64-dvd`, and `rhel-10.2-x86_64-dvd.iso`. Keep the shared profile example generic;
apply this datastore value only in the external deployment profile.

!!! warning

    `run --execute` sequentially creates, reconfigures, powers on, powers off, and destroys two vSphere
    VMs from the same candidate to prove machine-ID uniqueness. Only one clone runs at a time. These
    operations consume datastore, compute, network, DHCP, and vCenter capacity and may incur cost.
    Confirm the exact candidate, validation folder, datastore, resource pool, and isolated approved
    network before execution. Do not use a production workload network.

Preflight requires Go 1.25.12, a mode-`0600` external shared profile, an existing safe evidence
directory, one unambiguous powered-off RHEL 10.2 candidate VM Template, and an approved DHCP network.
The profile must provide a credential-free HTTPS endpoint plus exact datacenter, datastore, folder,
cluster, build username, and Ansible username. Leave `vsphere_resource_pool` empty to select the
cluster root `<vsphere_cluster>/Resources`; set it to an exact selector to use a custom nested pool.
An insecure profile also requires the separate
`--allow-insecure-vsphere` acknowledgement.

Use `plan` first. It validates local arguments, naming, profile safety, TLS policy, and the evidence
parent but performs no provider contact and no mutation:

```shell
scripts/validate-template plan \
    --candidate linux-rhel-10.2-candidate-20260809T120000Z-run-alpha-01 \
    --profile-file /secure/packer/shared-profile.yaml \
    --network validation-dhcp \
    --validation-folder validation-clones \
    --evidence-file /secure/validation/run-alpha-01.json \
    --timeout 20m
```

Inject credentials only through the approved Infisical runner. The validator accepts
`PKR_VAR_vsphere_username` and `PKR_VAR_vsphere_password`; there are no credential flags and the
endpoint must not contain user information:

```shell
scripts/infisical-run \
    --metadata /secure/infisical/metadata.json \
    --env production \
    --path /packer/vsphere \
    -- scripts/validate-template run \
    --execute \
    --candidate linux-rhel-10.2-candidate-20260809T120000Z-run-alpha-01 \
    --profile-file /secure/packer/shared-profile.yaml \
    --network validation-dhcp \
    --validation-folder validation-clones \
    --evidence-file /secure/validation/run-alpha-01.json \
    --timeout 20m
```

The timeout accepts `5m` through `60m`. The validator uses each exact clone MoRef for every mutation
and performs bounded power-off, destroy, and exact-reference absence verification for both clones on
success, error, timeout, SIGINT, or SIGTERM. If vCenter is unavailable or absence cannot be proven, no
promotable evidence is written. A mode-`0600` `<evidence-file>.cleanup-recovery.json` record preserves
the clone, candidate, folder, and task references needed for controlled recovery. Cleanup cannot guarantee absence when vCenter
cannot answer; stop and reconcile that exact reference before retrying.

Validation clone names are compact and candidate-bound:

```text
r102-v-<first-40-lowercase-hex-SHA256(candidate-name)>-<UTC-validation-start-lowercase>-<nonce>
```

The 40-hex prefix retains 160 bits of SHA-256, making cross-candidate collisions negligible while
leaving room under vSphere's strict nonempty, less-than-80-byte entity-name bound. The validation
name is at most 78 ASCII bytes and the control clone is exactly that name plus `c`, at most 79 bytes;
both hostnames remain at most 63 bytes. Evidence schema 3 recomputes the digest from the exact
candidate, UTC start, and embedded nonce and rejects hash-looking names that do not match. Cleanup
uses only these exact names and returned MoRefs; it never performs broad digest or prefix cleanup.

Never reuse an evidence basename after a failed attempt. Retain the existing schema-3 WAL and cleanup
recovery files unchanged for audit and reconciliation, then select a new evidence basename for any
separately authorized retry. Existing recovery records remain readable because their exact historical
clone names are data, not inputs to the new naming derivation.

Successful cleanup publishes canonical compact evidence schema version 3 with a trailing newline,
mode `0600`, and a 32 KiB maximum. The candidate `changeVersion` is observation evidence only. The
schema binds both clone names/MoRefs/UUIDs;
run and UTC timestamps; golden name; target datacenter/folder/datastore/resource-pool/network MoRefs;
DHCP provider/guest IPv4 agreement; cloud-init datasource/status/version/instance/hostname;
the selected NIC MAC; vmtools; validation and SSH host-key fingerprints; exact build, Ansible, and validation account names/sealing
booleans; both machine-ID hashes, their uniqueness, and dbus linkage; sealing-attestation hash; bounded phase timings; the existing
three promotion booleans; and `cleanup: "verified_absent"`. It contains no credentials, private key,
shadow hash, GuestInfo payload, or command output. Promotion rejects evidence schemas 1 and 2 and does not
allow the three operator booleans alone to satisfy validation.

Before first use, a maintainer with field-definition privileges must create one empty VirtualMachine
custom field. Validation never creates or renames definitions:

```shell
govc fields.add -type VirtualMachine packer.validation.evidence.v3
```

The external profile schema is version 2 and requires the non-secret `validation_lock_vm` field with
the exact production value
`/Datacenter-IT-Despacho/vm/Infrastructure/packer-validation-lock-v3`. The configurator validates this
operational value but deliberately does not emit it into Packer HCL, where it would be an unknown
variable.

!!! warning

    Production remains blocked until the real external profile is upgraded to schema 2 with the exact
    authority path, the `packer.validation.evidence.v3` VirtualMachine custom field exists, the fixed
    helper is installed, and one post-migration dry plan/check succeeds. Do not perform those live
    steps from repository tests.

Build and install the fixed helper once outside a provider operation. Promotion never invokes
`go run` and never executes a repository helper:

```shell
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go build -trimpath -o /tmp/vsphere-lock ./cmd/vsphere-lock
sudo install -o root -g root -m 0755 /tmp/vsphere-lock /srv/iac/packer/bin/vsphere-lock
```

Every parent of the fixed helper path must be root/current-user owned and not group/other writable.
The final inode must be regular, owner-approved, mode `0755`, one link, and no larger than 64 MiB.
Promotion opens it with descriptor-relative `O_NOFOLLOW` traversal and executes
`/proc/self/fd/<fd>`; there is no production path override.

Live vCenter 8.0.3 evidence rejected both template primitives. Annotation-only v1 did not advance
`config.changeVersion`; annotation plus ExtraConfig v2 was rejected for the powered-off template and
applied no key. New execution of `preflight-cas` and `preflight-config-cas` therefore fails before a
provider connection. The three schema-v1 WALs and one schema-v2 WAL remain immutable, canonical audit
records. Their strict loaders and status/audit interpretation are unchanged; neither schema is mapped
to v3.

Production uses primitive `dedicated-lock-vm-extra-config-v3` and one global
reserved key, `guestinfo.packer.validation.lock.v3`, on a dedicated lock VM. The authority must be an
exact powered-off `VirtualMachine` with `template=false`; the separately bound candidate must be an
exact powered-off template and is read only. The authority is `packer-validation-lock-v3` at the exact
configured inventory path, has no virtual disks or NICs, is never powered on, and is not used for
workloads.

Validation and promotion require inventory/property read access to both exact objects and
`VirtualMachine.Config.AdvancedConfig` on only the lock VM. It never changes either annotation or any
candidate property. Acquisition writes one owner value with an ExtraConfig-only
`VirtualMachineConfigSpec` against the observed authority `ChangeVersion`. Typed `ConcurrentAccess` is
contention, never a retry signal. Release requires the same durable WAL, authority, target, operation
ID, owner hash, acquisition proof, and acquired version before one owned/version-bound CAS removes the
key. Mutations are never retried; ambiguous task results get one bounded read-only reconciliation.

Schema-v3 has separate strict kinds: frozen live-proof `lock-vm-preflight` and production
`lock-vm-acquire`. A mode-`0600` WAL is durably published before mutation and binds both identities,
original key absence/version, canonical owner value/hash, winner, acquired/restored versions, failure
state, and exact restoration proof. `acquisition_proof_sha256` derives from canonical immutable
primitive, authority, target, operation, owner-hash, and acquired-version fields, so it remains stable
after transition to `resolved`. Every post-publication persistence failure is surfaced.

The preserved live-proof invocation had this shape; do not rerun it as part of normal builds:

```shell
/srv/iac/packer/bin/vsphere-lock --execute <<'JSON'
{"actor":"maintainer-probe","candidate_identity":{"candidate_bios_uuid":"42000000-0000-0000-0000-000000000001","candidate_instance_uuid":"50000000-0000-0000-0000-000000000001","candidate_moref":"vm-123","candidate_name":"exact-candidate-template"},"deadline":"20260818T150045Z","lock_identity":{"candidate_bios_uuid":"42000000-0000-0000-0000-000000000002","candidate_instance_uuid":"50000000-0000-0000-0000-000000000002","candidate_moref":"vm-124","candidate_name":"packer-validation-lock-v3"},"operation":"preflight-lock-vm-cas","operation_id":"0123456789abcdef0123456789abcdef","recovery_path":"/secure/validation/new-lock-vm-preflight-v3.json","run_id":"preflight-20260818","started_at":"20260818T150000Z","timeout_seconds":45}
JSON
```

Pinned govmomi `v0.55.1` vcsim proves ExtraConfig add/removal and version advancement on an ordinary
VM. Live operation `de7ecc88f9cbedfcf22701d0f9c3a365` additionally proved one winner, typed
`ConcurrentAccess`, exact key removal, and an untouched target; its resolved WAL is preserved.

The fixed helper owns production WAL creation and transitions for `acquire-lock-vm`, `verify-lock-vm`,
`release-lock-vm`, `status-lock-vm`, and `recover-stale-lock-vm`. Mutation operations require
`--execute`; status and verification are read-only. Responses contain sanitized identities, versions,
operation ID, owner hash, proof hash, state, and reserved-key count. They never contain owner values,
annotations, credentials, provider messages, or caller-controlled paths. Legacy v1/v2 mutation and
preflight operations are unsupported before provider connection; `legacy-status` remains available
for immutable WAL audit without returning raw values.

Resolved WAL files are retained as bounded audit records. They may be deleted only after the
corresponding promotion/validation evidence is durably retained and an operator has verified state
`resolved`. An `intent`, `acquired`, `failed`, or `uncertain` WAL must never be deleted or reused.

Stale recovery is never automatic. It requires the exact schema-v3 `lock-vm-acquire` WAL and binding,
an age threshold from 300 through 604800 seconds, a UTC evaluation time, and `--execute`. Recovery
refuses foreign or duplicate keys. If a prior release removed the key but failed to persist `resolved`,
exact authority/target readback and an advanced version resolve the WAL without another mutation.

After both sequential clone absences are verified, the validator hashes the canonical pre-marker evidence and writes
one `packer.validation.evidence.v3` custom-field value to the exact candidate MoRef. That compact value
binds the digest, schema, run ID, candidate MoRef, BIOS UUID, instance UUID, and observed candidate
`changeVersion`. Evidence also binds the lock primitive, authority and target identities, operation ID,
acquired authority version, stable acquisition proof, and exact sibling validation WAL basename. Evidence is published
only after exact marker readback. Promotion recomputes the digest and reads the marker again from the
validated candidate MoRef before cloning. Promotion first requires that sibling WAL to be canonical,
kind `lock-vm-acquire`, exact-proof bound, state `resolved`, and restored-key count zero. The marker is
non-secret, persists on the candidate, and is
replaced by each later successful validation; retaining old evidence after a newer validation will
therefore not authorize promotion.

The marker provides provider-state binding, not cryptographic separation. An actor who can modify the
evidence file and has both `Global.SetCustomField` and lock-authority configuration rights can fabricate matching
state and coordinate the external lock; separate those authorities operationally when stronger
independence is required.

GuestInfo also writes `/run/packer-validation/expectation.json` as root-owned mode `0600`. The fixed
`sudo -n python3 -` validator reads that file to bind the selected MAC, instance ID, hostname, key
fingerprint, and account names without interpolating profile values into a remote shell command.

Every evidence path component must already exist, be owned by root or the invoking user, and not be
group/other writable; symlinks are rejected during descriptor-relative traversal from `/`. Publication
uses an owner-only temporary file, file fsync, no-replace `renameat2`, and parent-directory fsync without
returning to pathname authority. A bounded
`--max-evidence-age-seconds` promotion override accepts only 300 through 86400 seconds.
If the final directory fsync fails after rename, the validator reports the file as committed with
uncertain durability, restores the previous provider marker, and writes a mode-`0600` recovery record;
the visible evidence file is not promotable and is never reported as absent.
Marker recovery records are bounded to 16 KiB and include the exact evidence field key, previous and
owned marker values plus SHA-256 digests, candidate MoRef/UUIDs/changeVersion, run ID, and failure
phase. Restore only when the live marker still equals the recorded owned value; never overwrite a
foreign current marker.

Linux final sealing removes build and Ansible authorized keys and sudoers entries, removes both
identities from `sudo` and `wheel` when present, replaces their password hashes with a locked marker,
expires the accounts, and assigns a non-login shell. Missing accounts or groups are handled safely so
re-running the sealing command does not restore access.
Every Linux golden template requires cloud-init 21.3 or newer, an importable DataSourceVMware, and
open-vm-tools with a running `vmtoolsd`. The final readiness role also requires
`disable_vmware_customization: false`, VMware in `datasource_list`, and GuestInfo raw data to remain
enabled by its default or an explicit true value.

Both parts of the networking contract matter. Setting `disable_vmware_customization: false` lets
cloud-init consume vSphere `deployPkg` customization metadata, but cloud-init must also be allowed to
render networking. The former `network: {config: disabled}` policy rejected that static network
metadata and left DHCP or SLAAC active, so an effective network-disable or network-activation-skip
policy is forbidden.

Debian 11 is build-blocked. Its configured signed repositories provide cloud-init 20.4.1, below the
21.3 VMware datasource floor, and this project has no maintained signed repository supplying a newer
package. `build.sh` and `scripts/packer-run` reject Debian 11 before Packer or centralized state
evaluation, and Debian 11 is absent from the GitLab CI matrix. Raw Packer invocation retains an
Ansible pre-task guard before any provisioning role. Do not bypass apt verification or install an
unsigned snapshot; provide a maintained, signed package source with cloud-init 21.3 or newer before
enabling Debian 11.

### Clone-time Linux bootstrap transports

VMware Guest Customization and VMware GuestInfo are distinct clone-time transports:

- Guest Customization uses `clone.customize` and VMware Tools `deployPkg` metadata. The traditional
  examples set hostname and network values, but they do **not** create a replacement SSH user or
  install an SSH key after sealing. They are not sufficient for operational access on their own.
- GuestInfo uses `guestinfo.metadata` and `guestinfo.userdata` raw data consumed by
  DataSourceVMware. Each Terraform example derives `instance-id` and `local-hostname` from
  `var.vm_name`; its user-data must create the clone-time user/key required for access.

Do not combine `clone.customize` with GuestInfo raw data in one example. Whichever transport is
selected must provide a clone-time user/key path because sealing removes the build and Ansible
credentials.
The Linux command verifies at least one shutdown mechanism before changing credentials. After
credential mutation starts, every exit requests poweroff through available systemd and non-systemd
fallbacks and records sealed or failed state. Software cannot mathematically guarantee physical
poweroff, so disposable-clone validation and promotion evidence remain mandatory.
Windows uses VMware Tools guest customization plus Sysprep and does not use Cloudbase-Init. Final
sealing clears Winlogon autologon identity and password values and removes known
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
    linux-rhel-10.2-candidate-20260803T120000Z-run-alpha-01 \
    --profile-file /secure/packer/shared-profile.yaml \
    --validation-evidence /secure/validation/run-alpha-01.json \
    --dry-run
```

After the dry-run JSON names the expected candidate, golden, and previous golden, run the same
command without `--dry-run`. The command validates schema-3 evidence and its exact resolved sibling WAL
before resolving `govc`, descriptor-opens the fixed `/srv/iac/packer/bin/vsphere-lock` binary, acquires
the global dedicated-lock-VM CAS, clones the candidate to a unique temporary target, verifies
the clone, marks it as a template, rotates an existing golden, and then renames the clone to golden.
It never deletes the candidate. Promotion provenance is atomically published when practical under
`$PACKER_MANIFESTS_DIR/promotions/`; use `--record-path` only with an absolute normalized path.
The forward-operation budget defaults to 600 seconds. Rollback, temporary cleanup, and lock release
receive a new independent 300-second budget when recovery begins; each provider call is limited to the
smaller of 30 seconds or the remaining budget. Each lock-helper child has an exact 45-second hard cap;
the parent allows only the additional two-second termination margin.

!!! warning

    vSphere clone and rename operations are separate API calls. Promotion is NOT atomic. Consumers
    can briefly observe no golden name between rotation and the final rename. Do not run concurrent
    promotions for the same base name outside this CAS-locked command.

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
scripts/packer-run --configuration /home/ricardo/.config/packer --plugins /home/ricardo/.config/packer/plugins --no-logs -- build -force -on-error=ask \
    --only vsphere-iso.windows-server-standard-core \
    -var-file="config/build.pkrvars.hcl" \
    -var-file="config/common.pkrvars.hcl" \
    -var-file="config/vsphere.pkrvars.hcl" \
    builds/windows/server/2022
```

`scripts/packer-run` is the supported direct entry point. It provisions and verifies state before
Packer starts. Raw Packer commands are unsupported unless the same effective tree has already passed
`scripts/packer-state evaluate --provision` and the corresponding environment variables are set.
Use the explicit `--no-logs` state option for secret-bearing builds that must retain normal standard
output and error without enabling Packer debug logs. It is mutually exclusive with `--logs`; do not
substitute `/dev/null`, because log targets must be regular files when logging is enabled.
Use `--plugins` only with an existing trusted Packer plugin tree. The wrapper validates the path and
canonical plugin layout without executing, copying, installing, downloading, or modifying plugins.
`--configuration` remains an independent writable-state selection; ambient `PACKER_PLUGIN_PATH` is
always removed and never selects a plugin tree.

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
