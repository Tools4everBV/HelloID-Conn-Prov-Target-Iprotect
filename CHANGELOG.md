# Change Log

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com), and this project adheres to [Semantic Versioning](https://semver.org).

## [2.0.0] - 29-12-2026

This release changes the authentication to support the CSRF protection that is available as of IProtect version 10.2. See the README for more information.

### Added

- Support for CSRF protection (XSRF token) in the authentication, all queries and the logout.
- Clear error message when the login fails because of an invalid username and/or password or a missing license.

### Changed

- **Breaking:** IProtect version 10.2 or higher with CSRF protection enabled is now required.
- **Breaking:** The scripts now add `/Webcontrols` to the `BaseUrl`. Remove `/Webcontrols` from the `BaseUrl` in the HelloID configuration when upgrading.
- **Breaking:** The account import now returns the `SalaryNR` of the employee as `AccountReference` and `UserName` instead of the `PersonId`.
- Updated the README with the new authentication, prerequisites and endpoints.

### Fixed

- The delete script no longer ignores all errors when deleting an employee or person, only the error `No where match`.

### Removed

- The functions `Get-JSessionID` and `Confirm-AuthenticationResult`, replaced by `Get-IProtectAuthenticationContext`.

## [1.2.0] - 01-07-2025

Added support for retrieving departments autorizationGroups and freeSelectFields.
Added support for ' and &
Added support for importPermissions
Several other small fixes

## [1.1.0] - 20-03-2025

Fixes after first implementation. Added import scripts for account and account access.

## [1.0.0] - 19-02-2025

This is the first official release of _HelloID-Conn-Prov-Target-IProtect_. This release is based on template version _2.0.1_.

### Added

### Changed

### Deprecated

### Removed