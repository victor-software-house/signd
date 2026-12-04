#!/bin/zsh -f
#MISE description="Validate the Developer ID profile's iCloud container and record team and UUID"
# Checks that the profile matches CLOUDKIT_CONTAINER and installs it for Xcode.
# The repo has no team id, so the team and UUID come from the profile at release time.
emulate -L zsh
setopt errexit nounset pipefail

() {
  fail() {
    print -u2 -- "✘ $1"
    exit 1
  }

  mkdir -p build
  if [[ -n ${MACOS_PROFILE_PATH:-} && -r $MACOS_PROFILE_PATH ]]; then
    cp "$MACOS_PROFILE_PATH" build/signd.provisionprofile
  else
    local -r raw_profile="${MACOS_PROVISIONING_PROFILE:-${SIGND_PROVISIONING_PROFILE:?}}"
    print -rn -- "$raw_profile" | base64 --decode > build/signd.provisionprofile
  fi

  security cms -D -i build/signd.provisionprofile > build/profile.plist
  local -r uuid="$(plutil -extract UUID raw -o - build/profile.plist)"
  local -r team="$(plutil -extract TeamIdentifier.0 raw -o - build/profile.plist)"

  # PlistBuddy steps through a key path at each colon, so dots stay intact.
  plutil -extract Entitlements xml1 -o build/profile-entitlements.plist build/profile.plist
  local containers container
  if ! containers="$(/usr/libexec/PlistBuddy -c 'Print :com.apple.developer.icloud-container-identifiers' build/profile-entitlements.plist 2> /dev/null)"; then
    containers="none"
  fi
  if ! container="$(/usr/libexec/PlistBuddy -c 'Print :com.apple.developer.icloud-container-identifiers:0' build/profile-entitlements.plist 2> /dev/null)"; then
    container=""
  fi
  if [[ $container != "${CLOUDKIT_CONTAINER:?}" ]]; then
    fail "the profile must list exactly the iCloud container $CLOUDKIT_CONTAINER, not $containers"
  fi
  if /usr/libexec/PlistBuddy -c 'Print :com.apple.developer.icloud-container-identifiers:1' build/profile-entitlements.plist > /dev/null 2>&1; then
    fail "the profile must list only one iCloud container ($CLOUDKIT_CONTAINER), not $containers"
  fi

  # Xcode 16 and later read installed profiles from this folder.
  local -r profiles="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
  mkdir -p "$profiles"
  cp build/signd.provisionprofile "$profiles/$uuid.provisionprofile"

  {
    print -r -- "SIGND_TEAM=$team"
    print -r -- "SIGND_PROFILE_UUID=$uuid"
  } > build/profile.env

  if [[ -n ${GITHUB_ENV:-} ]]; then
    cat build/profile.env >> "$GITHUB_ENV"
  fi

  print -r -- "✔ the profile is installed and lists $CLOUDKIT_CONTAINER"
}
