# Updates

App update artifacts.

- Current clients use the GitHub Releases API (`releases/latest`) for one complete signed APK asset.
- `legacy/` holds split APK parts for pre-2.1.0 clients that read `app_version.json` at the repository root.
- `app_version.json` remains at the repository root because older app versions hardcode that URL.

All releases are signed with the existing Twiddllo release certificate.
