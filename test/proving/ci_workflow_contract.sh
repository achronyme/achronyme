#!/usr/bin/env bash

set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
workflow="$repo_root/.github/workflows/proving-conformance.yml"
ci_workflow="$repo_root/.github/workflows/ci.yml"
llvm_workflow="$repo_root/.github/workflows/llvm-production-gate.yml"
release_workflow="$repo_root/.github/workflows/release.yml"

if [[ ! -f "$workflow" ]]; then
    printf 'missing reusable proving conformance workflow\n' >&2
    exit 1
fi

grep -Fq 'workflow_call:' "$workflow"
grep -Fq 'use_self_hosted:' "$workflow"
grep -Fq 'default: false' "$workflow"
grep -Fq "github.event.pull_request.head.repo.full_name == github.repository" "$workflow"
grep -Fq "'ubuntu-24.04'" "$workflow"
grep -Fq 'snarkjs@0.7.6' "$workflow"
grep -Fq 'npm ci --prefix scripts/proving/drand --ignore-scripts' "$workflow"
grep -Fq 'npm test --prefix scripts/proving/drand' "$workflow"
grep -Fq 'test/proving/ci_workflow_contract_test.sh' "$workflow"
grep -Fq 'test/proving/documentation_contract.sh' "$workflow"
grep -Fq 'test/proving/boss_fight_harness_test.sh' "$workflow"
grep -Fq 'test/proving/trusted_setup_workflow.sh' "$workflow"
grep -Fq 'uses: ./.github/workflows/proving-conformance.yml' "$ci_workflow"
grep -Fq 'uses: ./.github/workflows/proving-conformance.yml' "$release_workflow"
grep -Fq 'needs: [gate, proving]' "$release_workflow"

# Security invariants:
# 1. No workflow may unconditionally schedule jobs on self-hosted runners.
for wf in "$ci_workflow" "$workflow" "$llvm_workflow" "$release_workflow"; do
    if grep -Eq '^[[:space:]]*runs-on:[[:space:]]*(\[?[[:space:]]*)?self-hosted' "$wf"; then
        printf 'unconditional self-hosted runs-on forbidden in %s\n' "$wf" >&2
        exit 1
    fi
done

# 2. Release workflow must run strictly on GitHub-hosted runners.
if grep -Fq 'runs-on: self-hosted' "$release_workflow" || grep -Fq 'use_self_hosted: true' "$release_workflow"; then
    printf 'release workflow must never run on self-hosted runners\n' >&2
    exit 1
fi
grep -Fq 'runs-on: ubuntu-24.04' "$release_workflow"
grep -Fq 'use_self_hosted: false' "$release_workflow"

# 3. Reusable LLVM gate must also default use_self_hosted to false and gate on same-repo PRs.
grep -Fq 'use_self_hosted:' "$llvm_workflow"
grep -Fq 'default: false' "$llvm_workflow"
grep -Fq "github.event.pull_request.head.repo.full_name == github.repository" "$llvm_workflow"

if grep -Fq 'npm install --global' "$workflow"; then
    printf 'proving workflow must not mutate the hosted global npm prefix\n' >&2
    exit 1
fi

printf 'proving CI workflow contract passed\n'
