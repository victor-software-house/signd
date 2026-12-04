#!/bin/zsh -f
#MISE description="Build signed, notarized, and stapled build/signd.pkg and build/Signd.app.zip"
#MISE depends=["export"]
# Runs on the macOS runner after macos-signing loads both Developer ID keys
# and the notary key into a temporary keychain.
emulate -L zsh
setopt errexit nounset pipefail

() {
  local -r version="$(<VERSION)"

  rm -rf build/root build/installer
  mkdir -p \
    build/root/Applications \
    build/root/Library/LaunchAgents \
    build/root/Library/LaunchDaemons \
    build/installer

  ditto build/export/Signd.app build/root/Applications/Signd.app
  # launchd loads system jobs only when root owns them and nobody else can write.
  install -m 0644 Bundle/com.victor-software-house.signd.login.plist build/root/Library/LaunchAgents/
  install -m 0644 Bundle/com.victor-software-house.signd.updater.plist build/root/Library/LaunchDaemons/

  # pkgbuild marks bundles relocatable by default; signd must stay in /Applications.
  pkgbuild --analyze --root build/root build/components.plist
  plutil -replace 0.BundleIsRelocatable -bool NO build/components.plist
  pkgbuild \
    --root build/root \
    --component-plist build/components.plist \
    --scripts Bundle/scripts \
    --install-location / \
    --ownership recommended \
    --identifier com.victor-software-house.signd.pkg \
    --version "$version" \
    build/signd-component.pkg

  cp Bundle/Installer/welcome.html Bundle/Installer/conclusion.html build/installer/
  cp LICENSE build/installer/license.txt
  productbuild \
    --distribution Bundle/Installer/distribution.xml \
    --resources build/installer \
    --package-path build \
    --sign 'Developer ID Installer' \
    build/signd.pkg

  xcrun notarytool submit build/signd.pkg \
    --key "$NOTARY_KEY_PATH" \
    --key-id "$NOTARY_KEY_ID" \
    --issuer "$NOTARY_ISSUER_ID" \
    --wait
  xcrun stapler staple build/signd.pkg
  # Notarizing the package also covers the app inside it.
  xcrun stapler staple build/export/Signd.app
  ditto -c -k --keepParent build/export/Signd.app build/Signd.app.zip
}
