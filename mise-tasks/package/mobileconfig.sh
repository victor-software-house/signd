#!/bin/sh
#MISE description="Write and sign build/signd.mobileconfig with the team id of build/export/Signd.app"
# Runs after package inside the temp keychain.
# The repo has no team id, so the team comes from the signed app.
set -eu

fail() {
  echo "✘ $1" >&2
  exit 1
}

app=build/export/Signd.app
unsigned=build/signd.mobileconfig.unsigned
profile=build/signd.mobileconfig
rule=PayloadContent.0.Rules.0.TeamIdentifier

[ -d "$app" ] || fail "$app is missing: run export first"
# An unsigned build prints TeamIdentifier=not set, which does not match.
team=$(codesign -dv "$app" 2>&1 | sed -n 's/^TeamIdentifier=//p')
printf '%s\n' "$team" | grep -Eq '^[A-Z0-9]{10}$' || fail "the app's TeamIdentifier is ${team:-missing}, not 10 capital letters and digits"

cp Bundle/signd.mobileconfig "$unsigned"
plutil -replace "$rule" -string "$team" "$unsigned"
plutil -lint "$unsigned"
if grep -q TEAM_IDENTIFIER "$unsigned"; then fail "$unsigned still contains TEAM_IDENTIFIER"; fi
[ "$(plutil -extract "$rule" raw -o - "$unsigned")" = "$team" ] || fail "the profile's team is not the app's"

security cms -S -N 'Developer ID Application' -i "$unsigned" -o "$profile"
rm -f "$unsigned"
security cms -D -i "$profile" > /dev/null
echo "✔ $profile is CMS-signed and approves the login items of com.victor-software-house.signd for team $team"
