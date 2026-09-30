# RHEL 10 Bootstrap Lifecycle

## Objective

Build the smallest RHEL 10 candidate-to-validation workflow that creates a definitive user through Terraform-supplied cloud-init, proves real access externally, and revokes bootstrap access only after successful proof.

## Problem

The clean upstream baseline publishes images directly and keeps the privileged `packer` and `ansible` accounts indefinitely. Removing them during image construction would eliminate recovery when cloud-init fails. The lifecycle must retain bootstrap access in the candidate/golden and revoke it only on each successfully initialized deployment.

## Why

A failed cloud-init run must leave a usable recovery path. A successful deployment must not retain privileged build accounts.

## Scope

- Pilot only RHEL 10.
- Reuse the existing Packer, Ansible, and Terraform structure.
- Packer produces a uniquely named candidate with cloud-init enabled and bootstrap accounts retained.
- Terraform supplies cloud-init that creates one definitive SSH user.
- External SSH/Ansible proof requires successful cloud-init, expected identity, host fingerprint capture, non-interactive sudo, and active VMware Tools.
- A separate success-only Ansible action revokes `packer` and `ansible` on the deployed/validation VM.
- Emit one minimal local qualification result.
- Golden promotion remains manual and outside this pilot.

## Constraints

- No govc automation.
- No vSphere Custom Fields, evidence v4, lock VM, WAL, or versioned evidence protocol.
- No credentials, private keys, password hashes, or public-key bodies in evidence.
- Reuse the trusted operator-supplied `id_ansible.pub` for both bootstrap accounts; do not build an SSH wire-format parser. `packer` may also retain its externally supplied build password.
- Never run bootstrap revocation from cloud-init `runcmd`.
- Never revoke bootstrap accounts unless definitive SSH access and all health checks passed.
- Never promote the disposable validation clone.
- Keep implementation simple; no generic framework or all-distribution rollout.
- Delivery strategy: `ask-on-risk`; selected chain strategy: `feature-branch-chain`.
- TDD mode: off (no project/session TDD configuration found); use focused ordinary tests and syntax checks.

## Tasks

- [x] **RBL-1 — Prepare and build the RHEL 10 candidate**
  - Candidate keeps `packer` and `ansible` recovery access.
  - SELinux remains enforcing.
  - Candidate naming uses UUID identity.
  - Successful vSphere template: `linux-rhel-10.2-candidate-04cf578b-f4e1-4df6-bee1-bc760617f0d3`.

- [ ] **RBL-2 — Clone with Terraform and prove definitive access**
  - Route: delegated writer; multi-file write trigger.
  - Keep the existing simple Terraform cloud-init example; do not restore the former cleanup/evidence framework.
  - Create user `terraform` with the trusted `id_ansible.pub` key.
  - Attach the clone to `v900` with the user-approved static dual-stack addresses.
  - Prove cloud-init success, `terraform` SSH access, non-interactive sudo, SELinux enforcing, and VMware Tools.
  - Confirm `packer` and `ansible` still exist; do not revoke them in this task.

- [ ] **RBL-3 — Promote the validated candidate to golden**
  - Route: delegated writer; multi-file write trigger.
  - Add one small dry-run-first `govc` script that requires `--apply` for mutation.
  - Promote an exact powered-off candidate template to the stable `-golden` template.
  - Verify the new golden before cleanup.
  - Retain the selected candidate as the sole rollback candidate and delete older sibling candidates only after successful promotion.
  - Keep `packer` and `ansible` unchanged by explicit user decision.

## Acceptance Criteria

1. Terraform clones the exact successful candidate onto `v900`.
2. Cloud-init creates `terraform` with the trusted public key.
3. Fresh SSH as `terraform`, `sudo -n`, SELinux enforcing, and VMware Tools all pass.
4. `packer` and `ansible` remain present after proof.
5. The candidate template remains unchanged.
6. No revocation, evidence framework, Custom Fields, or lock/WAL is introduced.
7. Golden promotion is dry-run-first, exact-candidate bound, verifies cutover before cleanup, and retains one rollback candidate.

## Verification Evidence

- RBL-1 writer checks: Packer format PASS; Terraform format PASS; diff check PASS.
- RBL-1 Bats execution unavailable because `bats` is not installed.
- Initial independent verification: FAIL. High findings: unsafe direct YAML key interpolation, definitive username collisions, and missing guaranteed cloud-init installation. Medium findings: same-second naming collision and textual-only tests.
- Bounded correction applied: Terraform `jsonencode` cloud-config, reserved-account/key validation, Kickstart cloud-init installation, Packer `uuidv4()` naming, and eight executable offline Python/Terraform-console tests.
- Parent spot check: 8 tests PASS; HCL2 `uuidv4()` evaluation PASS; diff check PASS.
- Independent re-verification raised complex SSH wire-format validation as additional scope. The user explicitly chose to trust the supplied `id_ansible.pub`; that parser and its tests were removed. The redundant Bats wrapper and generated caches were also removed with explicit authorization.
- Final focused checks: Packer format PASS; Terraform format PASS; 6 Python/Terraform behavioral tests PASS; diff check PASS.
- Runtime harness: N/A for RBL-1 because builds and Terraform provider operations remain prohibited.

## Progress

- Clean worktree created from `origin/develop` at `b65270f`.
- RBL-1 candidate built successfully in vSphere in 10m54s.
- Cloud-init was removed from the Kickstart package list by explicit user choice; the runtime profile remains enabled so Ansible installs/configures it.
- The prior complex proof-and-revocation implementation was reverted.
- Network selected for the disposable clone: `v900`.
- User-approved static addressing: IPv4 `172.30.240.8/22` via `172.30.240.1`; IPv6 `2801:184:f:c900::fea8/64` via `2801:184:f:c900:fe80::1` (fall back to `fe80::1` only if required).
- The previous shared cleanup module was inspected from preserved history; only its simple user/key rendering concept is retained because the current example is already smaller.

## Next Step

Implement and test the small promotion script, inspect its dry-run against the exact successful candidate, then use the user's explicit authorization to replace the existing golden and prune older candidates while retaining the selected source candidate.
