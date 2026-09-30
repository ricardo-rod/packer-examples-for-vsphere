# Consolidate lifecycle worktrees

## Goal
Keep the simplified RHEL 10 lifecycle in the main repository directory while preserving the previous branch and all local deployment state.

## Authorized scope
User authorized consolidation and asked not to rerun the test suites. No provider operations, push, merge to develop, or changes to image behavior.

## Tasks
- [x] Back up both worktrees, including ignored Terraform state and local inputs. Exclude only Git internals, regenerable provider caches, and Python caches.
  - Private archives: `~/.local/state/packer/worktree-backup-20260930T161859Z/{main,clean}.tar.gz`.
  - Complete archive listing succeeded; SHA-256 checksums recorded externally.
- [x] Commit current lifecycle source and preserve old dirty worktree in a named stash; retain unrelated `.gitignore` edits separately.
  - `917ccbe`: RHEL 10 key bootstrap and dual-stack clone source/tests.
  - `e3f1e91`: generic explicit golden promotion script/tests.
  - Named stashes: `backup: secure-template-sealing worktree before lifecycle consolidation` and `backup: clean lifecycle unrelated gitignore before consolidation`.
  - No suites rerun; previous verification retained. Native promotion review remains pending.
- [x] Switch main directory to `feat/clean-image-lifecycle`, restore its local Terraform files, and remove the additional worktree only after backup and structural readback.
  - Main directory: `/home/ricardo/repositories/packer/packer-examples-for-vsphere`.
  - One Git worktree remains; main tracked working tree is clean.
  - Terraform local inputs, plan, state, backup state, provider lock/cache and Packer manifests were copied; local state files matched byte-for-byte before removal.
  - Local `~/.local/state/packer/run-rhel10-build.sh` now targets the main directory; its previous version is in the private backup.
  - Old ignored validation source and `.atl` artifacts were preserved outside the active tree in the same private backup.
  - No provider operations, test suites, push, or develop merge.

## Checks
Use Git status/worktree list and archive/file integrity checks only; no repeated test suites.

## Recovery
The original branch, named stashes, and private external archives preserve both starting states. Do not automatically apply the old stash onto the new feature branch.
