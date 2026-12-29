# Changelog

All notable changes to Cipher are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). While the major version is 0, a minor version can contain breaking changes.

## [Unreleased]

### Changed

- Requires .NET 11 (was .NET 10), with the newest stable libraries; the package version is 0.4.0.
- Now includes the work from the feature branches (`feature/rsa-keys`, `feature/signatures`); the package version is 0.3.0. Earlier history lives on those branches.
- NuGet package ID is now `Abderrelmsd.Cipher` (the `Abderrelmsd.` prefix avoids clashes on nuget.org). Namespaces and assembly names are unchanged. Packages come from nuget.org, so the GitHub Packages feed and its sign-in are gone from `nuget.config` and CI.
- Now depends on `Microsoft.Extensions.Hosting.Abstractions` 10.0.12 (to read the host environment).
- The default key store now uses the registered `TimeProvider`.
- Package version set to 0.2.0, the version the other packages in this set already depend on.

### Added

- `CipherOptions.AllowInMemoryKeyStore`. Outside the Development environment, using the default in-memory key store now throws `InvalidOperationException` unless this is set. It only applies when a host environment is registered, so plain `ServiceCollection` setups are unaffected.
- `Cipher.Testing` package with `KeyStoreContract.VerifyAsync`, a framework-independent contract test for `IKeyStore` implementations.
- README section on supplying your own key store.
- GitHub Actions workflow that restores, builds, tests and packs on every push and pull request.
- `SECURITY.md` and this changelog.
- Package license (MIT) and tags in the NuGet package metadata.

### Removed

- Names of unreleased packages from the feed mapping in `nuget.config`.

## [0.2.0]

The version current when this repository was made public. Earlier history was not kept in this file.
