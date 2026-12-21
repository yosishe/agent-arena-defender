#!/bin/sh
set -eu
cd "$(dirname "$0")"
command -v gitleaks >/dev/null || { echo 'Install Gitleaks first.' >&2; exit 1; }
for repo in . agents/yossi agents/roi; do
    test -e "$repo/.git" && test -x "$repo/.githooks/pre-commit" || {
        echo "Missing $repo or its hook. Run git submodule update --init --recursive." >&2
        exit 1
    }
    hooks=$(git -C "$repo" config --get core.hooksPath || true)
    case "$hooks" in
        .githooks) ;;
        '') if (cd "$repo" && test -e "$(git rev-parse --git-path hooks/pre-commit)"); then
                echo "Preserve the existing pre-commit hook in $repo and add Gitleaks to it." >&2
                exit 1
            fi ;;
        *) echo "Existing hooks path in $repo. Integrate Gitleaks there first." >&2; exit 1 ;;
    esac
done
for repo in . agents/yossi agents/roi; do
    git -C "$repo" config --local core.hooksPath .githooks
    git -C "$repo" hook run pre-commit
    git -C "$repo" log -1 --format="$repo %h %s"
done
