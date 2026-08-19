---
icon: lucide/key-round
---

# Run Packer with Infisical

Use a configurator Machine Identity to bootstrap and write static configuration, then a separate read-only runtime Machine Identity to inject it into Packer commands. The scripts default to Infisical Cloud (`https://app.infisical.com`); set `INFISICAL_DOMAIN` to another HTTPS origin for a dedicated or self-hosted Infisical deployment. Plaintext HTTP is always rejected.

## Safety boundary

- Metadata contains only organization ID, project ID, server-generated project slug, project name, domain, environments, approved paths, the non-secret configurator Client ID when known, and bounded non-secret pending-operation records when approval workflows are active.
- Tokens come from protected environment variables or bounded internal authentication. Universal Auth Client Secrets are accepted only through a protected environment variable or hidden controlling-TTY prompt, never ordinary stdin. Packer secret values use either a hidden TTY prompt or explicit writer `--stdin`. Provider output is captured in bounded process memory and sensitive values are never accepted as arguments or written to files.
- Every direct Infisical API request uses a 10-second connection timeout and a 60-second total timeout. Transport and timeout failures are reported generically without provider response bodies.
- The runtime identity needs read access only. The configurator identity needs project/environment/folder and secret write permissions.
- Per-build operating-system passwords and password hashes are intentionally out of Infisical scope. `scripts/packer-run` generates and validates that pair in its ephemeral child-process boundary.
- A Machine Identity cannot retrieve its own initial Universal Auth Client Secret from Infisical. Capture it once when the identity is configured, protect it outside this repository, and rotate it through Infisical.

## Plan modes

### Free: operator-assisted

The Free plan supports five total human or machine identities, Machine Identities, unlimited projects, exactly three environments, and secret folders. It does not include paid Access Controls or Custom Roles.

For the operator-assisted workflow, create the exact `iac-pN` project online in the Infisical UI first. Then perform an interactive human login, capture the short-lived token without printing it, and let bootstrap reuse that exact project while reconciling `dev`, `staging`, `prod`, and the approved folders:

```bash
set +x
export INFISICAL_TOKEN="$(infisical login --domain="https://app.infisical.com" --method=user --interactive --plain --silent)"
if [[ -n ${INFISICAL_TOKEN} ]]; then
  scripts/infisical-bootstrap --project iac-p0
else
  printf 'Infisical interactive login returned no token.\n' >&2
fi
unset INFISICAL_TOKEN
```

The same short-lived human token can perform local writes and reads during an assisted session. This is not unattended automation: a human must log in interactively again when the token expires, and the token should be unset when the local operation finishes.

The Free plan permits organization-scoped and project-scoped Machine Identities within its limit of five total human or machine identities. Reaching that quota may present an upgrade prompt; remove only identities confirmed unused before creating another one. Project count does not consume the identity quota.

Use built-in roles only when they grant the required operation without unnecessary access. Without paid Access Controls or Custom Roles, the intended granular configurator/runtime separation may not be expressible. If a safe read-only runtime role is unavailable, retain the operator-assisted human login rather than granting a build identity broad access.

### Paid: unattended

Use separate configurator and runtime Machine Identities for unattended automation. Pro supplies Access Controls and unlimited identities. Advanced is required only when the permission design needs Custom Roles.

## 1. Bootstrap

The required non-secret input is the exact project name (`iac-p0`, `iac-p1`, and so on). You may also select an external metadata path; its default is `${XDG_STATE_HOME:-$HOME/.local/state}/packer-examples-for-vsphere/infisical-iac-pN.json`.

```bash
scripts/infisical-bootstrap --project iac-p0
```

Without an existing `INFISICAL_TOKEN`, the first bootstrap asks visibly for the configurator Client ID and then asks for its Client Secret through a hidden `/dev/tty` prompt. Bootstrap authenticates once, reuses that same configurator token for reconciliation and final read-only health verification, and installs metadata only after the project, environments, and folders report healthy. Metadata then stores only `configuratorClientId`; later bootstrap and write operations reuse it and ask only for the hidden Client Secret. The internally obtained token and Client Secret remain in bounded process memory and are never exported into the caller shell.

For noninteractive configurator automation, supply both Universal Auth inputs through the environment and remove them when the operation finishes:

```bash
export INFISICAL_UNIVERSAL_AUTH_CLIENT_ID="<configurator-client-id>"
export INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET="<configurator-client-secret>"
scripts/infisical-bootstrap --project iac-p0
unset INFISICAL_UNIVERSAL_AUTH_CLIENT_ID INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET
```

An existing short-lived `INFISICAL_TOKEN`, including the Free-plan interactive human-login fallback above, remains supported and takes precedence. In a non-TTY session, bootstrap fails immediately unless it receives either that token or both Universal Auth environment inputs.

The bootstrap does not accept an organization selector. Project discovery and creation are scoped by the configurator identity itself. It records and later validates the `orgId` returned by Infisical, preventing a caller-supplied organization mismatch. New projects are created without sending a slug, so Infisical generates it.

The bootstrap validates the exact display-name/slug pairs Development (`dev`), Staging (`staging`), and Production (`prod`) before mutation, then reconciles these paths in every environment:

```text
/packer/vsphere
/packer/windows
/packer/rhel
/packer/sles
/packer/hcp
```

Metadata is atomically written with mode `0600`. Existing metadata must match the returned project identity and HTTPS domain; unsafe files, permissions, ownership, symlinks, and environment identity drift fail closed. Failed writes remove their staging file.

To create fail-closed placeholders immediately after folder verification, opt in explicitly. Bootstrap reuses its one configurator authentication for the entire operation. A completed batch installs metadata normally. If a paid-plan approval policy returns a pending request, bootstrap installs metadata containing the pending-operation ledger, exits `3`, and does not print `result healthy` or the bootstrap-success line:

```bash
scripts/infisical-bootstrap --project iac-p0 --dummy-secrets
```

## 2. Configure static values in batch

Use the batch configurator to inspect or populate the approved static key/path mapping. Authentication happens once for the entire batch. With no `--env`, all three environments are selected; repeat `--env` to restrict the scope. With no `--group`, all approved groups are selected: `vsphere`, `windows`, `rhel`, `sles`, `hcp`, and `proxy`.

Create only missing entries as intentionally unusable placeholders:

```bash
scripts/infisical-configure \
  --metadata "$HOME/.local/state/packer-examples-for-vsphere/infisical-iac-p0.json" \
  --dummy
```

Restrict a batch to one environment and group:

```bash
scripts/infisical-configure \
  --metadata "$HOME/.local/state/packer-examples-for-vsphere/infisical-iac-p0.json" \
  --env dev \
  --group vsphere \
  --dummy
```

Dummy values use a versioned invalid marker plus a cryptographically random suffix and the provider comment `MUST REPLACE BEFORE PACKER USE`. The `PKR_VAR_vsphere_username` dummy begins with that marker and includes `administrator@vsphere.local` for recognition, but the marker and random suffix ensure it is not a usable username. The vSphere password and every other approved static key retain the generic marker-plus-random format. All dummies are deliberately unsuitable for vSphere, Microsoft, Red Hat, SUSE, and HCP authentication. Existing placeholders and configured values are never overwritten by `--dummy`, and `infisical-run` refuses any fetched marker before starting Packer.

`PKR_VAR_vsphere_insecure_connection` is intentionally not stored in Infisical and receives no dummy secret. Keep the non-secret profile setting `vsphere_insecure_connection = false` in external `.pkrvars.hcl` or profile files.

Interactive mode is the default. It prompts through `/dev/tty` with terminal echo disabled for missing or placeholder entries; empty input skips that entry. Existing configured values are neither shown nor prompted unless replacement is explicitly enabled:

```bash
scripts/infisical-configure \
  --metadata "$HOME/.local/state/packer-examples-for-vsphere/infisical-iac-p0.json" \
  --env dev \
  --group vsphere \
  --replace-existing
```

Inspect state without writing:

```bash
scripts/infisical-configure \
  --metadata "$HOME/.local/state/packer-examples-for-vsphere/infisical-iac-p0.json" \
  --check
```

Check output contains only environment, approved path, key name, and `missing`, `placeholder`, `configured`, or `pending`. Exit `0` means the requested operation completed, `2` means the CLI scope or mode is invalid, and `3` means interactive/check entries remain unresolved or a write is pending approval. Provider, authentication, timeout, and schema failures use the existing generic automation failure contract and never print provider bodies or values. Partial batches are safe to rerun because completed entries are read from Infisical and pending entries are blocked by the local ledger before any provider lookup or write.

Approval workflows are a paid-plan concern; Infisical Free does not provide them. Official v4 secret GET returns only a secret or `404`, so it cannot prove whether an earlier request remains pending. When POST or PATCH immediately returns an approval, metadata atomically records only the environment, approved path, key name, create/update operation, and bounded opaque approval ID. It never stores the requested value, a hash, token, or Client Secret.

After checking the approval in Infisical, explicitly acknowledge the operator-confirmed resolution. The command validates the exact project/key/path and performs a safe GET schema check, but it does not claim that the request was approved or rejected. It removes only the named ledger entry:

```bash
scripts/infisical-configure \
  --metadata "$HOME/.local/state/packer-examples-for-vsphere/infisical-iac-p0.json" \
  --acknowledge-pending \
  --env dev \
  --path /packer/rhel \
  --key PKR_VAR_rhsm_activation_key
```

Per-build passwords, password hashes, and public keys are not part of the approved static mapping. Do not create placeholders for them; generate and deliver them through the separate ephemeral build boundary.

## 3. Write one static value

Use the configurator identity, never the runtime identity. The key must match its fixed path. The writer reuses `configuratorClientId` from metadata and prompts only for the Client Secret when no short-lived token or automation secret is available. Omit `--stdin` for a hidden Packer-secret prompt.

```bash
scripts/infisical-write \
  --metadata "$HOME/.local/state/packer-examples-for-vsphere/infisical-iac-p0.json" \
  --env dev \
  --path /packer/vsphere \
  --key PKR_VAR_vsphere_password
```

For a protected pipeline, provide exactly one value on standard input:

```bash
protected_secret_source | scripts/infisical-write --stdin \
  --metadata "$HOME/.local/state/packer-examples-for-vsphere/infisical-iac-p0.json" \
  --env dev \
  --path /packer/hcp \
  --key HCP_CLIENT_SECRET
```

Configurator authentication never consumes ordinary standard input: its Client Secret comes only from `INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET` or hidden `/dev/tty`. Therefore `--stdin` remains dedicated to the Packer secret value. Legacy metadata without `configuratorClientId` is migrated only after successful Universal Auth and project identity validation.

Approved keys are the documented Packer vSphere/proxy variables, Windows product-key variants, RHSM activation key and Organization ID, SCC email and code, and HCP client/project credentials. Both `PKR_VAR_scc_email` and `PKR_VAR_scc_code` belong under `/packer/sles`; current SLES HCL marks both values sensitive, so neither belongs in pkrvars, the YAML profile, or other Git-visible configuration. Explicit `-var-file` assignments have higher precedence than `PKR_VAR_*`, so adding either SCC name to `scc.pkrvars.hcl` would override this Infisical injection. Both `PKR_VAR_rhsm_activation_key` and `PKR_VAR_rhsm_organization` belong under `/packer/rhel`: the activation key is a credential, while Organization ID is protected as sensitive operational metadata by project policy. Neither belongs in pkrvars or Git-visible configuration. Build passwords, hashes, and public keys are rejected.

If an Infisical secret-protection policy returns a pending approval instead of a completed secret, the writer atomically records the same non-secret pending ledger entry, exits with status `3`, and reports only that approval is pending. It never reports the secret as written or resubmits that key while the ledger entry remains.

## 4. Inspect configuration health

Use the explicit status command for later independent checks after bootstrap. It authenticates separately with the configurator identity and compares Infisical with the recorded metadata and fixed environment/folder policy. The status command performs only project and folder `GET` requests. It never reads a secret endpoint, prints secret names or values, or changes provider state.

```bash
scripts/infisical-status \
  --metadata "$HOME/.local/state/packer-examples-for-vsphere/infisical-iac-p0.json"
```

Omit `--env` to inspect Development, Staging, and Production, or select one environment with `--env dev`, `--env staging`, or `--env prod`. Output is line-oriented and stable: it reports the metadata project name/slug, each selected environment, every approved path as `present` or `missing`, and a final `result healthy` or `result drift`. Project and organization IDs are deliberately omitted.

The command exits `0` when the selected scope is healthy, `3` for detected identity or folder drift, `4` for configurator authentication failure, `5` for a provider read failure, and `6` for invalid metadata or provider response schema. It uses the same token override and protected configurator Universal Auth boundary as bootstrap and write.

## 5. Run with read-only access

Provide a short-lived `INFISICAL_TOKEN`, or let the helper authenticate with Universal Auth environment variables. The helper removes ambient `INFISICAL_API_URL` and `INFISICAL_DOMAIN` overrides, passes the HTTPS-validated metadata origin through the CLI's explicit `--domain` flag, captures `infisical login --plain --silent` and `infisical export --format=json` output internally, validates every exported key against the selected approved path, and never prints secret values.

```bash
export INFISICAL_UNIVERSAL_AUTH_CLIENT_ID="<runtime-client-id>"
export INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET="<runtime-client-secret>"
scripts/infisical-run \
  --metadata "$HOME/.local/state/packer-examples-for-vsphere/infisical-iac-p0.json" \
  --env dev \
  --path /packer/vsphere \
  -- packer build builds/linux/ubuntu/24-04-lts
```

Multiple `--path` options are supported. Infisical requires the recorded Project ID for Machine Identity reads. Runtime authentication remains a distinct read-only boundary: it uses only an existing runtime `INFISICAL_TOKEN` or the runtime Universal Auth environment variables shown above and never reuses `configuratorClientId` or prompts for configurator credentials. Before launch, the helper removes every `INFISICAL_*` variable, adds only approved fetched secret variables, and replaces itself with the target via `os.execvpe`. The target therefore receives its exact exit status and signals without an intermediate `infisical run` process.

After export and before process replacement, the runner checks every fetched selected value for the versioned placeholder marker. If any marker remains, it reports only the affected key names, environment, and approved paths, then exits without starting the target. It does not require or inspect groups that were not selected with `--path`.

### Local vSphere and RHSM fallback

When none of `INFISICAL_TOKEN`, `INFISICAL_UNIVERSAL_AUTH_CLIENT_ID`, or `INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET` is present in the runtime environment, `infisical-run` may read vSphere credentials from exactly `$HOME/.config/packer/vsphere.env` and RHSM credentials from exactly `$HOME/.config/packer/rhel.env`. A run selecting both approved paths merges the two fixed key sets. Infisical always has precedence when any runtime authentication variable is present, even when it is empty. Incomplete, invalid, or failing Infisical authentication fails closed and NEVER reads either local file.

Local delivery supports only `/packer/vsphere` and `/packer/rhel`. Selecting `/packer/windows`, `/packer/sles`, or `/packer/hcp` without Infisical runtime authentication fails before local file access or target execution. The vSphere file must contain both required keys and may contain the two optional proxy keys:

```text
PKR_VAR_vsphere_username=<vsphere-username>
PKR_VAR_vsphere_password=<vsphere-password>
PKR_VAR_communicator_proxy_username=<optional-proxy-username>
PKR_VAR_communicator_proxy_password=<optional-proxy-password>
```

Replace every angle-bracket placeholder before use. Unknown keys, duplicate keys, empty required values, and repository placeholder markers are rejected.

The RHSM file permits and requires exactly these two nonempty keys:

```text
PKR_VAR_rhsm_activation_key=<activation-key>
PKR_VAR_rhsm_organization=<organization-id>
```

The format is deliberately not shell syntax:

- The file must be valid UTF-8 with LF line endings and remain within the runner's bounded size limit.
- Blank lines and lines beginning with `#` are ignored.
- Every data line is `KEY=VALUE`, split only at the first `=`.
- Values are raw, single-line text. Quotes are not removed, backslashes are not escapes, and `$`, command substitutions, and variable references are never expanded or executed.
- Spaces, `#`, and additional `=` characters are valid inside a value. Control characters are rejected.

Create or rotate the local fallback with the interactive helper. It reads both values from the controlling terminal, hides password entry, validates the complete destination chain, and publishes the file atomically with mode `0600`:

```bash
scripts/configure-vsphere-env
scripts/configure-rhel-env
```

Each helper has a fixed destination and fixed key set, accepts no arguments or ambient credential values, and uses GNU Readline on the controlling terminal. The vSphere password and RHSM activation key are hidden; the usernames/organization values are visible. If optional communicator proxy credentials are needed, add their documented `KEY=VALUE` lines manually to `vsphere.env` while preserving mode `0600`; never place credential values in command arguments or shell history. The raw format rules above still apply.

The runner does not create or rewrite this file. Before reading, it rejects symlink components, unsafe parent ownership or write permissions, non-regular files, owners other than the effective user, modes other than `0600`, hard links, and oversized files. It opens components without following links, reads through the resulting descriptor, and revalidates the file descriptor after reading.

Remove the fallback as soon as it is no longer needed:

```bash
rm -- "$HOME/.config/packer/vsphere.env" "$HOME/.config/packer/rhel.env"
rmdir -- "$HOME/.config/packer" 2>/dev/null || true
```

Rotate one mode by rerunning its configurator and confirming replacement. Removing local files does not affect Infisical; removing or unsetting all runtime Infisical authentication variables is required before local delivery can be selected.

## Cloud to self-hosted

Set the same origin during bootstrap and every later operation. Metadata prevents an accidental domain switch.

```bash
export INFISICAL_DOMAIN="https://infisical.example.test"
scripts/infisical-bootstrap --project iac-p0
```

## Official interfaces

- `GET/POST /api/v1/projects`; project creation omits the optional `slug` and validates the returned `project.id`, `project.slug`, name, and organization.
- `GET /api/v1/projects/{projectId}` and `POST /api/v1/projects/{projectId}/environments`.
- `GET/POST /api/v2/folders`; status uses only the project-detail and folder `GET` interfaces.
- `GET`, `POST`, and `PATCH /api/v4/secrets/{secretName}` with values and placeholder comments in JSON request bodies, never arguments.
- `infisical login --domain <validated-origin> --method=universal-auth --plain --silent` with `INFISICAL_UNIVERSAL_AUTH_CLIENT_ID` and `INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET`.
- `infisical export --domain <validated-origin> --format=json --projectId=... --env=... --path=...` with `INFISICAL_TOKEN`; stdout is captured and parsed in memory before true target process replacement.
