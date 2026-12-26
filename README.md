# BDPS APK integrity manifests

This public repository is owned by `Prince59vip59`. Upload each APK to a GitHub
Release (or another directly reachable HTTPS URL), then open **Actions >
Generate APK integrity manifest > Run workflow**. Enter the Android
`version_code`, the APK URL, and any optional minimum version, Telegram channel,
or ban message. The workflow hashes the configured APK entries and commits
versioned and latest manifests.

The app fetches manifests without a proxy or backend from
`https://raw.githubusercontent.com/Prince59vip59/BDPS/main/manifests/v<versionCode>.json`.
The official Telegram channel is https://t.me/BADTEAMBACK.
