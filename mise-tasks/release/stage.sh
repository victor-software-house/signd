#!/usr/bin/env bash
#MISE description="Put signed macOS files on a draft release at HEAD before verctl publishes it"
# A published release rejects uploads once locked.
# Add each file to a draft at HEAD first, then let `verctl release` publish it.
set -euo pipefail

read -r version < VERSION
tag="v$version"
title="signd $version"
sha=$(git rev-parse HEAD)
assets=(build/signd.pkg build/Signd.app.zip build/signd.mobileconfig)

existing_draft_id() {
  gh api "repos/${GITHUB_REPOSITORY:?}/releases" \
    --jq ".[] | select(.draft == true and (.tag_name == \"$1\" or .name == \"$2\")) | .id" |
    head -n 1
}

existing_id=$(existing_draft_id "$tag" "$title")
if [ -n "$existing_id" ]; then
  gh api -X DELETE "repos/${GITHUB_REPOSITORY:?}/releases/${existing_id}"
fi

gh release create "$tag" "${assets[@]}" \
  --draft \
  --target "$sha" \
  --title "$title" \
  --notes ""
