#!/bin/sh
#MISE description="Archive the Signd app in Release into build/Signd.xcarchive"
#MISE depends=["generate"]
# The team and profile UUID come from macos-signing or package:profile.
# project.yml sets them on the Signd app only.
# The version comes from VERSION.
set -eu

if [ -f build/profile.env ]; then
  # shellcheck disable=SC1091
  . ./build/profile.env
fi

team="${MACOS_TEAM_ID:-${SIGND_TEAM:?run package:profile first}}"
profile_uuid="${MACOS_PROFILE_UUID:-${SIGND_PROFILE_UUID:?run package:profile first}}"
version=$(cat VERSION)

rm -rf build/Signd.xcarchive
xcodebuild archive -project Signd.xcodeproj -scheme Signd \
  -configuration Release -archivePath build/Signd.xcarchive \
  OTHER_CODE_SIGN_FLAGS=--timestamp \
  SIGND_TEAM="$team" \
  SIGND_PROFILE_UUID="$profile_uuid" \
  MARKETING_VERSION="$version" \
  CURRENT_PROJECT_VERSION="$version"
