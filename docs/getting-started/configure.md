---
icon: octicons/gear-24
---

# Configure Your Environment

## Shared Non-Secret Profile

Use one external profile for topology and other non-secret values shared by development, staging,
and production. The default location is `/srv/iac/packer/config/profiles/shared`:

```shell
scripts/packer-profile-configure
scripts/packer-profile-configure --check
```

The wrapper requires `uv` and runs the implementation from its PEP 723 metadata and companion lock
file. It never falls back to an unpinned system PyYAML installation. The only supported entrypoint is
`scripts/packer-profile-configure`; invoking the Python implementation directly bypasses the locked
runtime contract and is unsupported.

Interactive mode asks one descriptive question for each of the 39 Packer fields and includes the
exact HCL name in every prompt. For automation, copy the tracked complete example outside the
repository, restrict it to mode `0600`, replace its placeholders, and supply it directly:

```shell
install -m 0600 packer-profile.example.yaml "$HOME/packer-profile.yaml"
scripts/packer-profile-configure --input-file "$HOME/packer-profile.yaml"
scripts/packer-profile-configure --input-file "$HOME/packer-profile.yaml" --yes
```

Optionally maintain per-image ISO coordinates in a separate catalog. The tracked example contains all
27 currently discoverable build images; a local catalog may contain any nonempty subset:

```shell
install -m 0600 packer-images.example.yaml "$HOME/packer-images.yaml"
nvim "$HOME/packer-images.yaml"
scripts/packer-profile-configure \
  --input-file "$HOME/packer-profile.yaml" \
  --images-file "$HOME/packer-images.yaml" \
  --profile-dir /absolute/profile/path
```

Each image ID is the repository-relative leaf build directory with `/` replaced by `-`, matching
`build.sh`'s `BUILD_VARS` filename rule. Every selected entry must provide a datastore path, Content
Library item, and `.iso` filename even if the current shared profile activates only one ISO source.
The Content Library item must match the item actually imported into vSphere; repository examples use
the authoritative downloaded ISO basename without the final `.iso` extension.
The configurator copies no catalog YAML into the profile. It safely reads the corresponding trusted
repository example, replaces only those three scalar assignments, and publishes the resulting exact
`<image-id>.pkrvars.hcl` file in the same atomic generation as the shared files. Selected files replace
same-name passthrough files; unselected safe passthrough files remain unchanged.

YAML mode requires exactly `.yaml`, schema version `2`, all 39 Packer fields, and the required
non-secret `validation_lock_vm` operational field. The configurator validates this absolute exact
inventory path but intentionally does not emit it into `.pkrvars.hcl`, where Packer would reject it as
an unknown variable. Supply the same external YAML to validation and promotion. Without `--yes`, it prints
the same complete review as interactive mode and asks the same single write confirmation. `--yes`
skips only that review and confirmation, allowing a non-TTY invocation without printing values.
`--yes` and `--allow-insecure-vsphere` are valid only with `--input-file`; `--images-file` also
requires `--input-file` for writes. `--check` is read-only and rejects shared input and write flags.
Use `--check` alone to validate the shared profile and passthrough-file safety without inferring ISO
intent. Use `--check --images-file "$HOME/packer-images.yaml"` to additionally compare every selected
generated image file byte-for-byte with the current repository example plus catalog values. The YAML
sources are parsed in place and never copied into the generated profile.

Pass another location only with an absolute path. Its parent must already exist and pass the safety
checks; the profile directory itself may already exist or may be created by the first publication:

```shell
scripts/packer-profile-configure --profile-dir /absolute/profile/path
```

The configurator creates the exact shared filenames selected by `project.json` and passed by
`build.sh` as explicit `-var-file` arguments:

| File | Non-secret scope |
| --- | --- |
| `vsphere.pkrvars.hcl` | Endpoint, TLS verification policy, topology, and datastore upload host policy |
| `common.pkrvars.hcl` | VM policy, template/export controls, Content Library and ISO source modes, provisioning, timeouts, and HCP registry policy |
| `build.pkrvars.hcl` | Guest username and **public** SSH key |
| `ansible.pkrvars.hcl` | Ansible username and **public** SSH key |
| `proxy.pkrvars.hcl` | Optional proxy host and port only |
| `linux-storage.pkrvars.hcl` | Required Linux disk layout, seeded from the repository default on first generation and preserved when customized |
| `network.pkrvars.hcl`, `rhsm.pkrvars.hcl`, `scc.pkrvars.hcl` | Empty compatibility files; template defaults or injected values apply |

`vsphere_resource_pool: ""` selects the root pool `<vsphere_cluster>/Resources`. Provide an exact
resource-pool selector only for a custom pool; nested selectors remain supported and are not rewritten.

Per-image files such as `linux-ubuntu-24-04-lts.pkrvars.hcl` are still required in the same
directory. Updates copy validated regular per-image files into the new generation before publication.
`config.sh` shows the complete flattening contract. Its retained vSphere, Windows, RHSM, and SCC
compatibility files intentionally contain no approved Infisical assignments. Run a build with the
shared profile directory as the positional configuration path:

```shell
scripts/infisical-run \
  --metadata "$HOME/.local/state/packer-examples-for-vsphere/infisical-iac-p0.json" \
  --env dev --path /packer/vsphere -- \
  ./build.sh --os Linux --dist "Ubuntu Server" --version 24.04 --auto-continue \
  /srv/iac/packer/config/profiles/shared
```

!!! warning "No-secret boundary and precedence"

    Packer precedence is defaults, then `PKR_VAR_*`, then auto-loaded variable files, then explicit
    `-var-file`/`-var` arguments. Therefore an Infisical `PKR_VAR_*` value does **not** override the
    explicit files used by `build.sh`. The generated files forbid all credential and private-material
    assignments, so the secret names are absent from the higher-precedence files and Infisical remains
    their only source. Do not add approved Infisical keys to any `.pkrvars.hcl` file, including
    `scc_email` or `scc_code`: `build.sh` passes those files explicitly, which would override the
    environment values injected by Infisical.

    Keep vSphere credentials, proxy credentials, Windows product keys, RHSM values, SCC registration
    email and code, HCP credentials, private keys, and tokens in Infisical. Build passwords and hashes
    are generated ephemerally by `scripts/packer-run`, not stored in Infisical. Public SSH keys are
    allowed for `build_key` and `ansible_key`.

!!! danger "Insecure vSphere TLS requires explicit acknowledgement"

    `vsphere_insecure_connection: true` disables vSphere certificate verification. The configurator
    always prints a prominent warning and refuses publication unless YAML mode also includes
    `--allow-insecure-vsphere`; `--yes` does not bypass this guard. Interactive mode exposes the field
    but cannot publish `true`, because acknowledgement flags are intentionally rejected without
    `--input-file`. `--check` remains read-only and prominently warns when an existing profile uses
    insecure TLS without requiring a write acknowledgement.

The tool requires Linux with `renameat2(RENAME_EXCHANGE)` support for updates. It builds and syncs a
complete sibling generation, revalidates the stable parent and original profile identity, exchanges
the two directories in one syscall, and syncs the parent. It fails before changing an existing
profile when atomic exchange is unavailable; first publication uses
`renameat2(RENAME_NOREPLACE)` so a concurrently appearing target is never overwritten.
Generated files and the hidden `.packer-profile-generation` identity marker are mode `0600`, while
the profile directory is mode `0750`.

The YAML input must be an owned, regular, single-link UTF-8 file of at most 64 KiB with exact mode
`0600`; symlinks, hardlinks, FIFOs, devices, sockets, unsafe ownership, and other permissions are
rejected. The parser accepts exactly one flat mapping and rejects duplicate, unknown, missing,
secret-like, or `PKR_VAR_*` keys; anchors, aliases, merge keys, tags, multiple documents, nested
collections, oversized scalars, and non-JSON implicit scalar typing are also rejected. Values such as
`yes`, `on`, and dates remain strings and fail their target type instead of being silently coerced.

The parent directory holds the concurrency lock, so replacing the profile cannot replace the lock.
Every value handled by this configurator is non-secret topology data or a public SSH key. The
interactive editor therefore displays the complete current or default value and preloads it into an
editable line. Enter accepts the visible value; standard terminal editing keys can correct it in
place. Prompts retain the familiar descriptive wording from `set-envvars.sh` and show the exact HCL
variable name in parentheses, for example
`Enter the FQDN of your vCenter Server instance (vsphere_endpoint) [required]: `,
`Enter the virtual hardware version (common_vm_version) [required]: `, and
`Enter the FQDN/IP of the proxy (communicator_proxy_host) [optional]: `. The parenthesized identifier
is the name used in the final review and generated HCL assignment. Before any staging or publication,
the tool prints every generated variable in stable order, then any selected image IDs and their three
full non-secret ISO values in stable order, shows empty optional shared values as `<omitted>`, and asks
`Write this profile? [y/N]: `. Only an explicit `y` or `yes` publishes the reviewed generation.

Secrets remain a separate Infisical flow. Its credential prompts stay hidden and are not affected by
the intentionally visible profile editor. The profile tool refuses symlinks, hardlinks, unsafe
ownership or permissions, repository destinations, unknown assignments, and non-canonical edits.
`--check` rejects an incomplete precommit generation. A safely identifiable old generation left only
because postcommit cleanup failed does not invalidate the committed profile. Use `--check` before a
build to report generated file names and profile status without printing values.

The canonical candidate/golden example converts the VM to an inventory template and disables image
Content Library export. Enabling image Content Library export requires a non-empty
`common_content_library`, a blank value is required while disabled, and template conversion and
Content Library export cannot both be enabled. ISO Content Library mode requires its library name and
a blank ISO datastore; datastore mode requires the datastore and a blank library name. Proxy host and
port must be set together. Disk provisioning retains canonical HTTP ports `8000` through `8099` and
requires a blank HTTP bind address.

The configurator accepts one shared schema; acceptance means a value is valid and can be generated,
not that every build template consumes it. Current static template applicability is:

| Template family | Accepted shared fields not consumed by that family |
| --- | --- |
| Windows Desktop 11 | `common_template_conversion`, `common_content_library_enabled`, `common_content_library`, `common_content_library_ovf`, `common_content_library_destroy`, `common_content_library_skip_export`, `common_http_ip`, `build_key`, `ansible_username`, `ansible_key`, `communicator_proxy_host`, `communicator_proxy_port` |
| Windows Server 2019/2022/2025 | `common_http_ip`, `build_key`, `ansible_username`, `ansible_key`, `communicator_proxy_host`, `communicator_proxy_port` |
| SLES 15 | `common_ovf_export_enabled`, `common_ovf_export_overwrite`, `common_ovf_export_image_files` |

Windows templates do consume `build_username`; only the public-key and Ansible-specific profile
fields listed above are ignored. Other template families consume the controls relevant to their
current implementations. This configurator does not rewrite templates or claim unsupported behavior.

## Example Variables

The project includes example variables files that you can use as a starting point for your own
configuration.

The [variables][packer-variables] are defined in `.pkrvars.hcl` files.

Run the config script `./config.sh` to copy the `.pkrvars.hcl.example` files to a `config`
directory.

```shell
./config.sh
```

The `config/` folder is the default folder. You can override the default by passing an alternate
value as the first argument.

You can set the region for your configuration and build scripts by passing the region code as an
argument to the scripts. Here are examples for two regions:

1. For San Francisco, CA (`us-west-1`), run:

      ```shell
      ./config.sh us-west-1
      ./build.sh us-west-1
      ```

2. For Los Angeles, CA (`us-west-2`), run:

      ```shell
      ./config.sh us-west-2
      ./build.sh us-west-2
      ```

## Configuration Variables

### Build

Configure the non-secret account name and public key in `config/build.pkrvars.hcl`. Do not persist the
build password or its hash: `scripts/packer-run` generates a matching ephemeral pair for every run.

!!! tip "Example Passwords and Keys."

    Replace the example passwords and keys.

```hcl linenums="1" title="config/build.pkrvars.hcl" hl_lines="1"
--8<-- "./builds/build.pkrvars.hcl.example:10:100"
```

You can also override the `build_key` value with contents of a file.

```hcl title="config/build.pkrvars.hcl"
build_key = file("${path.root}/config/ssh/build_id_ecdsa.pub")
```

For legacy automation that must supply a password, provide both `PKR_VAR_build_password` and
`PKR_VAR_build_password_encrypted` in the protected process environment. Generate the SHA-512 crypt
hash without putting the plaintext in arguments:

```shell
SALT=$(openssl rand -base64 12 | tr -dc 'A-Za-z0-9./' | cut -c1-16)
read -r -s -p 'Build password: ' PERSISTED_PASSWORD; printf '\n' >&2
export PKR_VAR_build_password="$PERSISTED_PASSWORD"
export PKR_VAR_build_password_encrypted="$({ printf '%s' "$PERSISTED_PASSWORD"; } | openssl passwd -6 -stdin -salt "$SALT")"
unset PERSISTED_PASSWORD SALT
```

Unset both variables immediately after the wrapper exits. A missing half, malformed hash, oversized
value, control character, or mismatch is rejected before Packer starts. Automatic generation is safer
because it avoids a reusable password and shell lifetime.

Generate a public key for the `build_key` for public key authentication.

```shell
ssh-keygen -t ecdsa -b 521 -C "<name@example.com>"
```

The following output is displayed:

```shell
Generating public/private ecdsa key pair.
Enter file in which to save the key (/Users/example/.ssh/id_ecdsa):
Enter passphrase (empty for no passphrase): **************
Enter same passphrase again: **************
Your identification has been saved in /Users/example/.ssh/id_ecdsa.
Your public key has been saved in /Users/example/.ssh/id_ecdsa.pub.
```

The content of the public key, `build_key`, is added the key to the `~/.ssh/authorized_keys` file of
the `build_username` on the Linux guest operating systems.

### Ansible

Edit the `config/ansible.pkrvars.hcl` file to configure the credentials for the Ansible account on
Linux machine images.

```hcl title="config/ansible.pkrvars.hcl"
ansible_username = "ansible"
ansible_key      = "<public_key>"
```

???+ info "Ansible User Password"

    A random password is auto-generated for the Ansible user.

    You can also override the `ansible_key` value with contents of a file, if required.

    ```hcl title="config/ansible.pkrvars.hcl"
    ansible_key = file("${path.root}/config/ssh/ansible_id_ecdsa.pub")
    ```

### Common

Edit the `config/common.pkrvars.hcl` file to configure the following common variables:

```hcl linenums="1" title="config/common.pkrvars.hcl" hl_lines="1 6 14 19 24 33"
--8<-- "./builds/common.pkrvars.hcl.example:10:45"
```

### Data Source

The default provisioning data source for Linux machine image builds is `http`. This is used to serve
the kickstart files to the Linux guest operating system during the build.

```hcl title="config/common.pkrvars.hcl"
common_data_source = "http"
```

???+ tip "Firewall"

    Packer includes a built-in HTTP server that is used to serve the kickstart files for Linux
    machine image builds.

    If a firewall is enabled on your Packer host, you will need to open `common_http_port_min` through
    `common_http_port_max` ports.

    :fontawesome-brands-linux: **VMware Photon OS**

       ```shell
       iptables -A INPUT -p tcp --match multiport --dports 8000:8099 -j ACCEPT
       ```

    :fontawesome-brands-ubuntu: **Ubuntu**

       ```shell
       sudo ufw allow 8000:8099/tcp
       sudo ufw reload
       ```

You can change the `common_data_source` from `http` to `disk` to build supported Linux machine
images without the need to use Packer's HTTP server. This is useful for environments that may not be
able to route back to the system from which Packer is running. For example, building a machine image
in VMware Cloud on AWS.

```hcl title="config/common.pkrvars.hcl"
common_data_source = "disk"
```

The Packer plugin's `cd_content` option is used when selecting `disk` unless the distribution does
not support a secondary CD-ROM. For distributions that do not support a secondary CD-ROM the
`floppy_content` option is used.

### HTTP Binding

If you need to define a specific IPv4 address from your host for Packer's built-in HTTP server,
modify the `common_http_ip` variable from `null` to a `string` value that matches an IP address on
your Packer host.

```hcl title="config/common.pkrvars.hcl"
common_http_ip = "172.16.11.254"
```

### Proxy (Optional)

Edit the `config/proxy.pkrvars.hcl` file to configure the following:

```hcl linenums="1" title="config/proxy.pkrvars.hcl" hl_lines="1"
--8<-- "./builds/proxy.pkrvars.hcl.example:10:100"
```

### VMware vSphere

Edit the `builds/vsphere.pkrvars.hcl` file to configure the following:

```hcl linenums="1" title="config/vsphere.pkrvars.hcl" hl_lines="1 7"
--8<-- "./builds/vsphere.pkrvars.hcl.example:10:42"
```

???- note "vSphere Distributed Resource Scheduler Disabled or Standalone ESXi Hosts"

    When targeting standalone ESXi hosts or vSphere clusters with vSphere DRS disabled, you must
    set the `vsphere_host` variable.

    **Example** (vSphere Clusters with vSphere DRS Disabled):

    ```hcl title="config/vsphere.pkrvars.hcl"
    ...
    vsphere_datacenter = "sfo-w01-dc01"
    vsphere_cluster    = "sfo-w01-cl01"
    vsphere_host       = "sfo-w01-esx01"
    vsphere_folder     = "sfo-w01-fd-templates"
    ...
    ```

    **Example** (Standalone ESXi Host Managed by vCenter Server):

    For a standalone ESXi host, managed by vCenter Server, comment or remove `vsphere_cluster`.

    ```hcl title="config/vsphere.pkrvars.hcl"
    ...
    vsphere_datacenter = "sfo-w01-dc01"
    //vsphere_cluster  = "sfo-w01-cl01"
    vsphere_host       = "sfo-w01-esx01"
    vsphere_folder     = "sfo-w01-fd-templates"
    vsphere_datacenter = "sfo-w01-dc01"
    //vsphere_cluster  = "sfo-w01-cl01"
    vsphere_host       = "sfo-w01-esx01"
    vsphere_folder     = "sfo-w01-fd-templates"
    ```

### Machine Images

Edit each `config/<type>-<build>-<version>.pkrvars.hcl` files to configure the following virtual
machine hardware settings, as required:

```hcl linenums="1" title="config/linux-photon-5.pkrvars.hcl" hl_lines="1 5 8 11"
--8<-- "./builds/linux/photon/5/linux-photon.pkrvars.hcl.example:10:100"
```

???+ note

    All `variables.auto.pkrvars.hcl` default to using:

    - [VMware Paravirtual SCSI controller][vmware-pvscsi] storage device
    - [VMXNET 3][vmware-vmxnet3] network card device
    - EFI Secure Boot firmware
    - Cloud Init
    - CD-ROM Type
    - CD-ROM Count
    - CPU Core and Count
    - Memory size
    - Disk Drive Size
    - Communicator Port (22 SSH, 5985 RDP)

### Linux Specific

#### Additional Packages

Edit the `config/linux-<build>-<version>.pkrvars.hcl` file to configure the additional packages to
be installed on the Linux guest operating system during the build.

```hcl title="config/linux-ubuntu.pkrvars.hcl"
// Additional Settings
additional_packages = ["git", "make", "vim"]
```

#### Red Hat Subscription Manager

Store both `PKR_VAR_rhsm_activation_key` and `PKR_VAR_rhsm_organization` in Infisical under
`/packer/rhel`. The activation key is a credential, and Organization ID is treated as sensitive
operational metadata by project policy; neither value belongs in pkrvars or Git-visible
configuration. See [Run Packer with Infisical](infisical.md) for configuration and runtime injection.

These variables are **only** used if you are performing a Red Hat Enterprise Linux Server build and
are used to register the image with Red Hat Subscription Manager during the build for system updates
and package installation.

Before the build completes, the machine image is disconnected from Red Hat Subscription Manager.

#### SUSE Customer Connect

Store `PKR_VAR_scc_email` and `PKR_VAR_scc_code` in Infisical under `/packer/sles`. Current SLES HCL
marks both values sensitive, so neither belongs in the shared profile, YAML input, pkrvars, or other
Git-visible configuration. In particular, do not add either assignment to `scc.pkrvars.hcl`:
`build.sh` passes that file with `-var-file`, which has higher precedence than `PKR_VAR_*` environment
injection. See [Run Packer with Infisical](infisical.md) for runtime injection.

These variables are **only** used if you are performing a SUSE Linux Enterprise Server build and are
used to register the image with SUSE Customer Connect during the build for system updates and
package installation.

Before the build completes, the machine image is unregistered from SUSE Customer Connect.

#### Network Customization

!!! note

    Static IP assignment is available for certain Linux machine images.

    For details on which distributions are compatible, please refer to the [Linux Distributions]
    table.

Edit the `config/network.pkrvars.hcl` file to configure a static IP address:

- IPv4 address, netmask, and gateway.
- DNS list.

By default, the network is set to use DHCP for its configuration.

```hcl title="config/network.pkrvars.hcl"
vm_ip_address = "172.16.100.192"
vm_ip_netmask = 24
vm_ip_gateway = "172.16.100.1"
vm_dns_list   = [ "172.16.11.4", "172.16.11.5" ]
```

#### Storage Customization

!!! note

    Storage settings are available for certain Linux machine images.

    For details on which distributions are compatible, please refer to the [Linux Distributions]
    table.

The configurator seeds `linux-storage.pkrvars.hcl` from the repository default when creating a
profile or migrating the legacy empty generated file. Edit the file in the generated shared profile
to configure a partitioning scheme. Later profile generations validate and preserve valid customized
storage bytes instead of replacing them with the default. `--check` requires the file and rejects
unsafe metadata, malformed HCL, unknown or secret assignments, and incompatible storage shapes.

Configure:

- Disk device and whether to use a swap partition.
- Disk partitions and related settings.
- Logical volumes and related settings (optional).

```hcl linenums="1" title="config/linux-storage.pkrvars.hcl" hl_lines="1"
--8<-- "./builds/linux-storage.pkrvars.hcl.example:10:100"
```

???+ note

    Setting `size = -1` can also be used for the last partition (Logical Volume) of `vm_disk_lvm` so
    that it fills the remaining space of the Volume Group.

[//]: Links
[packer-variables]: https://developer.hashicorp.com/packer/docs/templates/hcl_templates/variables
[vmware-pvscsi]: https://docs.vmware.com/en/VMware-vSphere/7.0/com.vmware.vsphere.hostclient.doc/GUID-7A595885-3EA5-4F18-A6E7-5952BFC341CC.html
[vmware-vmxnet3]: https://docs.vmware.com/en/VMware-vSphere/7.0/com.vmware.vsphere.vm_admin.doc/GUID-AF9E24A8-2CFA-447B-AC83-35D563119667.html
[Linux Distributions]: ../index.md#linux-distributions
