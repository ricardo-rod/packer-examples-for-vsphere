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

- [x] **RBL-1 — Prepare the RHEL 10 candidate and Terraform user-data**
  - Route: delegated writer; multi-file write trigger.
  - Make candidate naming unique without creating a generic lifecycle framework.
  - Require cloud-init for the RHEL 10 pilot.
  - Parameterize the existing Terraform template VM cloud-init example with definitive username and public key.
  - Keep bootstrap accounts untouched.
  - Checks: Packer/Terraform formatting, rendered cloud-config structure, focused static tests.
  - Forecast: 120–180 authored lines.

- [x] **RBL-2 — Prove access and revoke bootstrap accounts**
  - Route: delegated writer; multi-file write trigger.
  - Add one small external validation entry point using SSH/Ansible.
  - Require successful terminal cloud-init state, expected user, host fingerprint recording, `sudo -n`, and VMware Tools.
  - Invoke a separate Ansible revocation action only after every proof passes.
  - Verify `packer` and `ansible` are absent after revocation.
  - Failure at any earlier step must leave both accounts untouched.
  - Checks: shell/Ansible syntax and focused failure-order tests.
  - Forecast: 180–280 authored lines.

- [ ] **RBL-3 — Record and document the minimal qualification result**
  - Route: delegated writer; multi-file write trigger.
  - Record candidate identifier, validation VM identifier, host-key fingerprint, source revision, timestamp, outcome, and check booleans only.
  - Document manual golden promotion and failure recovery.
  - Checks: credential-leak assertions, JSON validation, documentation lint if available.
  - Forecast: 60–100 authored lines.

## Acceptance Criteria

1. When cloud-init is absent, running, degraded, or failed, bootstrap revocation is unreachable.
2. When definitive SSH, identity, sudo, or VMware Tools proof fails, bootstrap revocation is unreachable.
3. A successful proof revokes only `packer` and `ansible`; the definitive user remains usable.
4. The candidate remains unchanged and retains bootstrap recovery access.
5. Terraform/cloud-init contains no bootstrap-revocation command.
6. Evidence is local, minimal, valid JSON, and contains no credential material.
7. No govc or provider-side validation metadata is introduced.

## Verification Evidence

- RBL-1 writer checks: Packer format PASS; Terraform format PASS; diff check PASS.
- RBL-1 Bats execution unavailable because `bats` is not installed.
- Initial independent verification: FAIL. High findings: unsafe direct YAML key interpolation, definitive username collisions, and missing guaranteed cloud-init installation. Medium findings: same-second naming collision and textual-only tests.
- Bounded correction applied: Terraform `jsonencode` cloud-config, reserved-account/key validation, Kickstart cloud-init installation, Packer `uuidv4()` naming, and eight executable offline Python/Terraform-console tests.
- Parent spot check: 8 tests PASS; HCL2 `uuidv4()` evaluation PASS; diff check PASS.
- Independent re-verification raised complex SSH wire-format validation as additional scope. The user explicitly chose to trust the supplied `id_ansible.pub`; that parser and its tests were removed. The redundant Bats wrapper and generated caches were also removed with explicit authorization.
- Final RBL-1 checks: Packer format PASS; Terraform format PASS; 6 Python/Terraform behavioral tests PASS; diff check PASS. Commit `e00e66b` passed and closed native high-risk review.
- RBL-2 checks: Ansible syntax PASS; combined lifecycle suite 11 tests PASS; diff check PASS. Runtime proof remains pending on a disposable clone.
- Runtime harness: N/A for RBL-1 because builds and Terraform provider operations remain prohibited.

## Progress

- Clean worktree created from `origin/develop` at `b65270f`.
- Product decisions resolved: RHEL 10 pilot, VM Template candidate, shared bootstrap public key, minimal health contract, versioned golden plus stable alias, no govc automation.
- Baseline exploration completed.
- Corrected RBL-1 implementation is present at 206 additions and 18 deletions across existing RHEL 10/Terraform files and focused lifecycle tests.
- RBL-1 completed: RHEL 10 installs and requires cloud-init, candidate names include UUID identity, Terraform safely renders the trusted definitive user/key, reserved bootstrap usernames are blocked, and bootstrap accounts remain untouched.
- RBL-2 completed in source: one Ansible playbook proves cloud-init terminal success, definitive identity, sudo, VMware Tools, and host fingerprints before revoking bootstrap accounts and checking postconditions. Live execution remains pending.
- An accidental read-only status command targeted the dirty sibling; separate diagnosis confirmed no mutation. Future Git commands use explicit `git -C` worktree targeting.

## Next Step

Implement RBL-3 minimal local result/documentation, then obtain exact authorization for a real RHEL 10 build and disposable-clone execution of RBL-2.
