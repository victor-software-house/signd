#!/bin/zsh -f
#MISE description="Write build/ExportOptions.plist for the Developer ID export"
# package:profile or macos-signing sets the team and profile UUID.
# The repo has no team id, and the export sets Production for CloudKit.
emulate -L zsh
setopt errexit nounset pipefail

() {
  if [[ -r build/profile.env ]]; then
    source ./build/profile.env
  fi

  local -r team="${MACOS_TEAM_ID:-${SIGND_TEAM:?run package:profile first}}"
  local -r profile_uuid="${MACOS_PROFILE_UUID:-${SIGND_PROFILE_UUID:?run package:profile first}}"

  mkdir -p build
  cat > build/ExportOptions.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>method</key>
	<string>developer-id</string>
	<key>signingStyle</key>
	<string>manual</string>
	<key>signingCertificate</key>
	<string>Developer ID Application</string>
	<key>teamID</key>
	<string>${team}</string>
	<key>iCloudContainerEnvironment</key>
	<string>Production</string>
	<key>provisioningProfiles</key>
	<dict>
		<key>com.victor-software-house.signd</key>
		<string>${profile_uuid}</string>
	</dict>
</dict>
</plist>
EOF
}
