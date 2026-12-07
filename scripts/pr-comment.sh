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
# Send the body with `gh api <method> <path>`; on failure, warn with why GitHub refused it.
send() {
  local refused status
  refused="$(jq -n --rawfile b "$BODY" '{body:$b}' | gh api --method "$1" "$2" --input - 2>&1 >/dev/null)" && return 0
  status="$(grep -oE 'HTTP [0-9]{3}' <<<"$refused" | tail -n1)"
  case "$status" in
    "HTTP 401"|"HTTP 404") warn "could not comment on this pull request ($status) — give the job \`pull-requests: write\`." ;;
    "HTTP 403") if grep -qi "rate limit" <<<"$refused"; then
                  warn "GitHub rate-limited the comment ($status); the next run updates it."
                else
                  warn "could not comment on this pull request ($status) — give the job \`pull-requests: write\`."
                fi ;;
    "HTTP 422") warn "GitHub refused the comment's content ($status) — the full summary is in this run's step summary." ;;
    *) echo "SAW Guard: gh answered: $(head -n1 <<<"$refused")"
       warn "could not comment on this pull request (${status:-no answer from GitHub}) — see this step's log." ;;
  esac
}
if [ -n "$existing" ] && [ "$existing" != "null" ]; then
  send PATCH "repos/$repo/issues/comments/$existing" && echo "SAW Guard: updated the sticky PR comment."
elif [ "$VERDICT" != "clean" ]; then
  send POST "repos/$repo/issues/$PR_NUMBER/comments" && echo "SAW Guard: posted a sticky PR comment with remediation guidance."
else
  echo "SAW Guard: clean with no prior comment — nothing to post."
fi
exit 0
