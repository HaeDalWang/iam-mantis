#!/usr/bin/env bash
# The steps of action.yml. Inputs arrive as environment variables, never inside the script text.
set -euo pipefail

if [[ -z ${IAM_MANTIS:-} ]]; then
  case "$RUNNER_OS-$RUNNER_ARCH" in
    Linux-X64) target=x86_64-unknown-linux-musl ;;
    Linux-ARM64) target=aarch64-unknown-linux-musl ;;
    macOS-X64) target=x86_64-apple-darwin ;;
    macOS-ARM64) target=aarch64-apple-darwin ;;
    Windows-X64) target=x86_64-pc-windows-msvc ;;
    *) echo "::error::iam-mantis has no build for $RUNNER_OS $RUNNER_ARCH" && exit 2 ;;
  esac
  dir=$(mktemp -d)
  name=iam-mantis-$target.tar.gz
  gh release download "v$VERSION" --repo HaeDalWang/iam-mantis --dir "$dir" \
    --pattern "$name" --pattern "$name.sha256"
  (cd "$dir" && if command -v sha256sum >/dev/null; then sha256sum -c "$name.sha256"; else shasum -a 256 -c "$name.sha256"; fi)
  tar -xzf "$dir/$name" -C "$dir"
  IAM_MANTIS=$dir/iam-mantis
fi

args=(plan "$PLAN" --format markdown)
while IFS= read -r x; do [[ -z ${x// /} ]] || args+=(--forbid "$x"); done <<<"$FORBID"
while IFS= read -r x; do [[ -z ${x// /} ]] || args+=(--with "$x"); done <<<"$WITH"
[[ -z $MANAGED ]] || args+=(--managed "$MANAGED")

report=$(mktemp)
code=0
"$IAM_MANTIS" "${args[@]}" >"$report" || code=$?
if [[ ! -s $report ]]; then
  echo "::error::iam-mantis could not read its input, see the log above"
  exit 2
fi
cat "$report"
cat "$report" >>"$GITHUB_STEP_SUMMARY"
echo "exit-code=$code" >>"$GITHUB_OUTPUT"

if [[ $COMMENT == true && -n $PULL_REQUEST ]]; then
  marker='<!-- iam-mantis -->'
  body=$(mktemp)
  # a comment holds 65,536 characters
  printf '%s\n%s\n' "$marker" "$(head -c 60000 "$report")" >"$body"
  if [[ $(wc -c <"$report") -gt 60000 ]]; then
    printf '\n</details>\n\nCut off here. The step summary has the full report.\n' >>"$body"
  fi
  ids=$(gh api "repos/$GITHUB_REPOSITORY/issues/$PULL_REQUEST/comments" --paginate \
    --jq ".[] | select(.user.type == \"Bot\" and (.body | startswith(\"$marker\"))) | .id")
  id=${ids%%$'\n'*}
  if [[ -n $id ]]; then
    gh api --silent --method PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$id" -F "body=@$body"
  else
    gh api --silent "repos/$GITHUB_REPOSITORY/issues/$PULL_REQUEST/comments" -F "body=@$body"
  fi
fi

if [[ $code == 2 && $FAIL_ON_UNDECIDED != true ]]; then
  echo "::warning::iam-mantis could not judge every change, see the report"
  exit 0
fi
exit "$code"
