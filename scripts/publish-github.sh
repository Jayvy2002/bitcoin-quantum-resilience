#!/usr/bin/env bash
# Explicit opt-in publication; defaults private. Requires authenticated GitHub CLI.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 1 || ( "$1" != "--private" && "$1" != "--public" ) ]]; then
  echo "Usage: bash scripts/publish-github.sh --private|--public" >&2; exit 2
fi
command -v gh >/dev/null || { echo "Install GitHub CLI (gh) first." >&2; exit 1; }
gh auth status
if git remote get-url origin >/dev/null 2>&1; then
  echo "origin already exists; refusing to change it." >&2; exit 1
fi
owner=$(gh api user --jq .login)
repo="$owner/bitcoin-quantum-resilience"
echo "Creating $repo ($1) and pushing the current committed history."
if [[ -n $(git status --porcelain) ]]; then
  echo "Working tree is not clean; commit or review changes first." >&2; exit 1
fi
gh repo create "$repo" "$1" --description "Independent post-quantum Bitcoin research; experimental, no real funds" --source=. --remote=origin --push
