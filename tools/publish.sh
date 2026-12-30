#!/usr/bin/env bash
# Publish the current rules to the `release` branch. Run from a checkout of
# main with push rights; does nothing when the rules have not changed.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
python3 -m unittest discover -s tests -v

work="$(mktemp -d)"
trap 'git worktree remove --force "$work" 2>/dev/null || true' EXIT
if git ls-remote --exit-code --heads origin release >/dev/null 2>&1; then
  git fetch --quiet origin release
  git worktree add --quiet --detach "$work" origin/release
  # Without the index the serial would start again at 1 and overwrite what
  # is published under it.
  if [ ! -s "$work/v1/index.json" ]; then
    echo "the release branch has no v1/index.json; refusing to renumber" >&2
    exit 1
  fi
else
  git worktree add --quiet --detach "$work"
  git -C "$work" checkout --quiet --orphan release
  git -C "$work" rm -rfq .
fi

status=0
python3 tools/build.py --out "$work" --prev "$work/v1/index.json" \
  --released-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" || status=$?
if [ "$status" -eq 3 ]; then
  exit 0
elif [ "$status" -ne 0 ]; then
  exit "$status"
fi

# Publish only the tip of main: a run that started before a newer commit
# landed would otherwise put older rules out under a newer serial.
git fetch --quiet origin main
if [ "$(git rev-parse HEAD)" != "$(git rev-parse FETCH_HEAD)" ]; then
  echo "main has moved on; leaving publication to the run for its tip"
  exit 0
fi

serial="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["serial"])' "$work/v1/index.json")"
cp LICENSE NOTICE.md "$work/"
git -C "$work" add -A
git -C "$work" -c user.name="github-actions[bot]" \
  -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
  commit --quiet -m "Rules $serial (from $(git rev-parse --short HEAD))"
git -C "$work" push --quiet origin HEAD:release
echo "published serial $serial"
