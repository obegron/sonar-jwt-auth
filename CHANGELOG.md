# Changelog

## [0.1.4](https://github.com/obegron/sonar-jwt-auth/compare/v0.1.3...v0.1.4) — 2026-12-14

### Fixed

- After six hours without a successful signing-key refresh, the first scan now waits up to three seconds for fresh keys. Authentication still fails if the keys remain expired.
- If group synchronization fails, the plugin checks the latest SonarQube user record and denies access if the account was deactivated or removed during synchronization.
- The plugin now rejects a null `allowedPathPrefixes` during configuration reload and keeps the previous working configuration.

### Changed

- Scanner requests reuse the default endpoint list, reducing allocations per request.
- The installation and operations guides now explain when signing keys refresh and how long cached keys remain usable.
- Updated Maven build plugins, JUnit, and Mockito.

Existing valid configurations need no changes.
