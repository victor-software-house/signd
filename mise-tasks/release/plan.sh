#!/usr/bin/env bash
#MISE description="Write the version on HEAD, the commit to package and whether to build signd.pkg, to GITHUB_OUTPUT"
# Build when HEAD has a CHANGELOG section for VERSION and no published release exists yet.
# Missing releases and old drafts both count as unpublished.
# A push that releases nothing costs no macOS run.
# With publish off, a run builds HEAD as run artifacts.
set -euo pipefail

read -r version < VERSION
ref="$GITHUB_SHA"

is_published_release() {
  local draft
  draft=$(gh release view "v$1" --json isDraft --jq '.isDraft' 2> /dev/null) || return 1
  [ "$draft" = "false" ]
}

if [ "${PUBLISH:?}" != "true" ]; then
  build=true
elif ! grep -Fqx "## signd $version" CHANGELOG.md; then
  build=false
elif is_published_release "$version"; then
  build=false
else
  build=true
fi

echo "v$version build=$build ref=$ref"
printf 'version=%s\nbuild=%s\nref=%s\n' "$version" "$build" "$ref" >> "$GITHUB_OUTPUT"
