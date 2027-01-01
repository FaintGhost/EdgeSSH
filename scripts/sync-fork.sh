#!/usr/bin/env bash
set -euo pipefail

fail() {
  echo "::error::$1" >&2
  echo "$1" >> "$GITHUB_STEP_SUMMARY"
  exit 1
}

[[ -n "${SYNC_REPOSITORY:-}" ]] || exit 0
[[ "$SYNC_REPOSITORY" =~ ^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+$ ]] || fail "Invalid SYNC_REPOSITORY. Expected owner/repo."
git check-ref-format "refs/heads/$SYNC_BRANCH" || fail "Invalid SYNC_BRANCH."

current=$(git rev-parse HEAD)
git fetch --no-tags "https://github.com/$SYNC_REPOSITORY.git" "refs/heads/$SYNC_BRANCH"
target=$(git rev-parse FETCH_HEAD)
if ! git merge-base --is-ancestor "$target" "$current"; then
  if ! git -c user.name='github-actions[bot]' \
    -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    merge --no-edit "$target"; then
    git merge --abort || true
    fail "Merge of $target failed. Resolve the merge on main before retrying."
  fi
  if ! git diff --quiet "$current" HEAD -- .github/workflows; then
    fail "Workflow files changed. Review them and sync manually with GitHub Sync fork or an authorized merge. No push was made."
  fi
  git push origin HEAD:refs/heads/main --force-with-lease="refs/heads/main:$current" ||
    fail "Push failed. Check concurrent main changes, branch rules and Actions write permissions."
fi

sha=$(git rev-parse HEAD)
state=$(gh api "repos/$GITHUB_REPOSITORY/commits/$sha/status" --jq '.statuses[] | select(.context == "edgessh/production") | .state')
if [[ "$state" == success ]]; then
  echo "Already deployed $sha." >> "$GITHUB_STEP_SUMMARY"
else
  echo "Deploying $sha (no successful production status)." >> "$GITHUB_STEP_SUMMARY"
  echo "deployment_ref=$sha" >> "$GITHUB_OUTPUT"
fi
