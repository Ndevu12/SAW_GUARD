#!/usr/bin/env bash
# Fetch the base commit's own scan, kept by the gate's run on a push to the base branch, to
# $BASE_SCAN. Env: BASE_SHA, BASE_REF, BASE_SCAN, GITHUB_REPOSITORY, GH_TOKEN.
#
# Only a completed run of a push to the base branch, in this repository, at the base commit,
# answers. Values reach jq through $ENV, never by interpolation. The zip is not extracted: the
# summary reads only its report. Never fails the job; without the scan, findings in files stay
# with the pull request.
set +e -o pipefail
rm -f "$BASE_SCAN"
command -v gh >/dev/null 2>&1 || { echo "SAW Guard: 'gh' is not installed, so the base branch's scan was not looked up."; exit 0; }
[[ "$BASE_SHA" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || exit 0
export BASE_SHA BASE_REF GITHUB_REPOSITORY
runs="$(gh api --method GET "repos/$GITHUB_REPOSITORY/actions/runs" -f event=push -f status=completed \
          -f head_sha="$BASE_SHA" -f "branch=$BASE_REF" \
          --jq '.workflow_runs[] | select(.event == "push" and .head_sha == $ENV.BASE_SHA and .head_branch == $ENV.BASE_REF and .head_repository.full_name == $ENV.GITHUB_REPOSITORY) | .id' 2>&1)"
if [ $? -ne 0 ]; then
  echo "::notice title=SAW Guard base scan::could not look up the base branch's scan ($(grep -oE 'HTTP [0-9]{3}' <<<"$runs" | tail -n1)) — give the job \`actions: read\` so findings already in the base's files are told apart."
  exit 0
fi
for run in $runs; do
  [[ "$run" =~ ^[0-9]+$ ]] || continue
  artifact="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run/artifacts" \
              --jq '.artifacts[] | select(.name == "saw-guard-base-scan" and .expired == false and .size_in_bytes < 20000000) | .id' 2>/dev/null | head -n1)"
  [[ "$artifact" =~ ^[0-9]+$ ]] || continue
  if gh api "repos/$GITHUB_REPOSITORY/actions/artifacts/$artifact/zip" > "$BASE_SCAN" 2>/dev/null; then
    echo "SAW Guard: using the scan of run $run of $BASE_SHA for findings in files."
    exit 0
  fi
  rm -f "$BASE_SCAN"
done
echo "SAW Guard: no scan of $BASE_SHA kept by a push run was found; findings in files stay with this pull request."
exit 0
