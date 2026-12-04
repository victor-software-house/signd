#!/bin/zsh -f
#MISE description="Write and sign build/signd.mobileconfig with the team id of build/export/Signd.app"
# Runs after package inside the temp keychain.
# The repo has no team id, so the team comes from the signed app.
emulate -L zsh
setopt errexit nounset pipefail

() {
  fail() {
    print -u2 -- "✘ $1"
    exit 1
  }

  local -r app="build/export/Signd.app"
  local -r unsigned="build/signd.mobileconfig.unsigned"
  local -r profile="build/signd.mobileconfig"
  local -r rule="PayloadContent.0.Rules.0.TeamIdentifier"

  if [[ ! -d $app ]]; then
    fail "$app is missing: run export first"
  fi

  local -r inspect="$(codesign -dv "$app" 2>&1)"
  local team=""
  local line
  for line in "${(@f)inspect}"; do
    if [[ $line == TeamIdentifier=* ]]; then
      team="${line#TeamIdentifier=}"
      break
    fi
  done

  if [[ ! $team =~ '^[A-Z0-9]{10}$' ]]; then
    fail "the app's TeamIdentifier is ${team:-missing}, not 10 capital letters and digits"
  fi

  cp Bundle/signd.mobileconfig "$unsigned"
  plutil -replace "$rule" -string "$team" "$unsigned"
  plutil -lint "$unsigned"

  local -r content="$(<$unsigned)"
  if [[ $content == *TEAM_IDENTIFIER* ]]; then
    fail "$unsigned still contains TEAM_IDENTIFIER"
  fi
  if [[ $(plutil -extract "$rule" raw -o - "$unsigned") != "$team" ]]; then
    fail "the profile's team is not the app's"
  fi

  security cms -S -N 'Developer ID Application' -i "$unsigned" -o "$profile"
  rm -f "$unsigned"
  security cms -D -i "$profile" > /dev/null
  print -r -- "✔ $profile is CMS-signed and approves login items for team $team"
}
