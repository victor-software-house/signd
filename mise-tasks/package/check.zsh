#!/bin/zsh -f
#MISE description="Check Signd.app, signd.pkg, and Signd.app.zip against the packaging spec"
# Runs after package and notarization to check entitlements, icon, Gatekeeper,
# distribution metadata, payload ownership, and the zipped app's ticket.
emulate -L zsh
setopt errexit nounset pipefail

() {
  fail() {
    print -u2 -- "✘ $1"
    exit 1
  }

  local -r app="build/export/Signd.app"

  if [[ ! -x $app/Contents/MacOS/signd ]]; then
    fail "the bundle has no Contents/MacOS/signd"
  fi
  if [[ ! -f $app/Contents/Library/LaunchAgents/com.victor-software-house.signd.plist ]]; then
    fail "the bundle has no agent plist in Contents/Library/LaunchAgents"
  fi
  if ! codesign --verify --strict --deep --verbose=2 "$app"; then
    fail "the bundle's signature does not verify"
  fi

  # actool compiles AppIcon into Assets.car, and Xcode merges its name into Info.plist.
  if [[ $(plutil -extract CFBundleIconName raw -o - "$app/Contents/Info.plist") != AppIcon ]]; then
    fail "the Info.plist's CFBundleIconName is not AppIcon"
  fi
  local -r car_info="$(xcrun assetutil --info "$app/Contents/Resources/Assets.car")"
  if [[ ! $car_info =~ '"Name"[[:space:]]*:[[:space:]]*"AppIcon"' ]]; then
    fail "Contents/Resources/Assets.car has no AppIcon"
  fi

  # PlistBuddy steps through a key path at each colon, so dots stay intact.
  codesign -d --entitlements :- "$app" > build/entitlements.plist 2> /dev/null
  entitlement() {
    /usr/libexec/PlistBuddy -c "Print :$1" build/entitlements.plist 2> /dev/null
  }

  local keychain_group
  if ! keychain_group="$(entitlement keychain-access-groups:0)" || [[ $keychain_group != ?*.com.victor-software-house.signd ]]; then
    fail "the keychain access group is not <team>.com.victor-software-house.signd"
  fi
  if [[ $(entitlement com.apple.developer.icloud-container-identifiers:0) != "${CLOUDKIT_CONTAINER:?}" ]]; then
    fail "the iCloud container is not $CLOUDKIT_CONTAINER"
  fi
  if entitlement com.apple.developer.icloud-container-identifiers:1 > /dev/null; then
    fail "the bundle lists more than one iCloud container"
  fi
  if [[ $(entitlement com.apple.developer.icloud-services:0) != CloudKit ]]; then
    fail "the iCloud services are not CloudKit"
  fi
  if [[ $(entitlement com.apple.developer.icloud-container-environment) != Production ]]; then
    fail "the container environment is not Production"
  fi
  if [[ $(entitlement com.apple.developer.aps-environment) != production ]]; then
    fail "the push environment is not production"
  fi
  print -r -- "✔ bundle has agent plist, AppIcon, keychain group, container $CLOUDKIT_CONTAINER, CloudKit, Production, and push"

  if ! spctl --assess --type execute -vv "$app"; then
    fail "Gatekeeper rejects the bundle"
  fi
  if ! spctl --assess --type install -vv build/signd.pkg; then
    fail "Gatekeeper rejects the package"
  fi
  print -r -- "✔ Gatekeeper accepts the bundle and the package"

  rm -rf build/expanded
  pkgutil --expand build/signd.pkg build/expanded
  distribution() {
    xmllint --xpath "$1" build/expanded/Distribution
  }

  # Package.swift's .macOS(.v27) is macOS 27.0.
  local -r manifest="$(<Package.swift)"
  local floor=""
  if [[ $manifest =~ '\.macOS\(\.v([0-9]+)\)' ]]; then
    floor="${match[1]}.0"
  fi
  if [[ -z $floor ]]; then
    fail "Package.swift names no macOS deployment target"
  fi

  if [[ $(distribution 'string(//title)') != signd ]]; then
    fail "the distribution's title is not signd"
  fi
  if [[ $(distribution 'string(//options/@hostArchitectures)') != arm64 ]]; then
    fail "the distribution's hostArchitectures is not arm64"
  fi
  if [[ $(distribution 'string(//allowed-os-versions/os-version/@min)') != "$floor" ]]; then
    fail "the distribution's allowed-os-versions is not macOS $floor"
  fi
  if [[ $(distribution 'string(//domains/@enable_localSystem)') != true ]]; then
    fail "the distribution's domains do not enable the local system"
  fi
  print -r -- "✔ distribution has title signd, arch arm64, floor macOS $floor, and local system enabled"

  # launchd loads system jobs only when root owns them with mode 0644.
  local -a payload_list=( "${(@f)$(pkgutil --payload-files build/signd.pkg)}" )
  local -a bom_lines=( "${(@f)$(lsbom -f -p fUGm build/expanded/signd-component.pkg/Bom)}" )
  payload_owner() {
    local -r target=$1
    if (( ${payload_list[(Ie)$target]} == 0 )); then
      fail "the package's payload does not list $target"
    fi
    local owner="none"
    local line
    local -a cols
    for line in "${bom_lines[@]}"; do
      cols=( "${(@ps:\t:)line}" )
      if [[ ${cols[1]:-} == "$target" ]]; then
        owner="${cols[2]}:${cols[3]} ${cols[4]}"
        break
      fi
    done
    if [[ $owner != "root:wheel 100644" ]]; then
      fail "$target has owner and mode $owner, not root:wheel 100644"
    fi
  }

  payload_owner ./Library/LaunchAgents/com.victor-software-house.signd.login.plist
  payload_owner ./Library/LaunchDaemons/com.victor-software-house.signd.updater.plist
  print -r -- "✔ payload installs login hook and updater daemon owned by root:wheel with mode 0644"

  # The updater downloads Signd.app.zip, so its app must carry its own ticket.
  rm -rf build/unzipped
  ditto -x -k build/Signd.app.zip build/unzipped
  if ! xcrun stapler validate build/unzipped/Signd.app; then
    fail "the zipped app has no valid ticket"
  fi
  if ! spctl --assess --type execute -vv build/unzipped/Signd.app; then
    fail "Gatekeeper rejects the zipped app"
  fi
  print -r -- "✔ zipped app has a valid ticket and passes Gatekeeper"
}
