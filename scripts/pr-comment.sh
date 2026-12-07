#!/usr/bin/env bash
# Post or update SAW Guard's one sticky comment on a pull request.
#
# Env: BODY (file holding the comment), PR_NUMBER, VERDICT, GITHUB_REPOSITORY, GH_TOKEN.
# Only a comment this token's own account wrote is reused, so a comment carrying the marker cannot
# stand in for it. The body is passed as a file through `jq --rawfile`. Never fails the job: when it
# cannot comment it warns.
set +e -o pipefail
marker="<!-- saw-guard-summary -->"
earlier_marker="<!-- strix-worm-scan-summary -->"
repo="$GITHUB_REPOSITORY"
warn() { echo "::warning title=SAW Guard PR comment::$1"; exit 0; }
command -v gh >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 \
  || warn "'gh' or 'jq' is not installed on this runner, so the pull request was not commented on."
[ -s "$BODY" ] || warn "the summary could not be rendered, so the pull request comment was not updated — see the summary step's log."
[[ "$PR_NUMBER" =~ ^[0-9]+$ ]] || warn "no pull request to comment on."
me="$(gh api user --jq .login 2>/dev/null)"
[[ "$me" =~ ^[A-Za-z0-9-]+$ ]] || me="github-actions[bot]"
existing="$(gh api "repos/$repo/issues/$PR_NUMBER/comments" --paginate \
            --jq ".[] | select(.user.login == \"$me\") | select((.body|contains(\"$marker\")) or (.body|contains(\"$earlier_marker\"))) | .id" 2>/dev/null | head -n1)"
cannot="could not comment on this pull request — give the job \`pull-requests: write\`."
if [ -n "$existing" ] && [ "$existing" != "null" ]; then
  jq -n --rawfile b "$BODY" '{body:$b}' \
    | gh api --method PATCH "repos/$repo/issues/comments/$existing" --input - >/dev/null 2>&1 \
    && echo "SAW Guard: updated the sticky PR comment." || warn "$cannot"
elif [ "$VERDICT" != "clean" ]; then
  jq -n --rawfile b "$BODY" '{body:$b}' \
    | gh api --method POST "repos/$repo/issues/$PR_NUMBER/comments" --input - >/dev/null 2>&1 \
    && echo "SAW Guard: posted a sticky PR comment with remediation guidance." || warn "$cannot"
else
  echo "SAW Guard: clean with no prior comment — nothing to post."
fi
exit 0
