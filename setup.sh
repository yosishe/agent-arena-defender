#!/bin/sh
set -eu
cd "$(dirname "$0")"
command -v gitleaks >/dev/null || { echo 'Install Gitleaks first.' >&2; exit 1; }
test -x .githooks/pre-commit || { echo 'Missing executable .githooks/pre-commit' >&2; exit 1; }
hooks=$(git config --get core.hooksPath || true)
case "$hooks" in
    .githooks) ;;
    '') if test -e "$(git rev-parse --git-path hooks/pre-commit)"; then
            echo "Preserve the existing pre-commit hook and add Gitleaks to it." >&2
            exit 1
        fi ;;
    *) echo "Existing hooks path. Integrate Gitleaks there first." >&2; exit 1 ;;
esac
git config --local core.hooksPath .githooks
git hook run pre-commit
