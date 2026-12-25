# Contributing to Windows App Attestation

Thanks for helping improve `windows_app_attestation`. Bug reports, fixes,
documentation, and feature proposals are welcome.

## Before you start

- Search the [existing issues](https://github.com/lokeylabs/windows_app_attestation/issues) to see whether the problem or idea is already reported.
- For large changes or protocol changes, open an issue first so the approach can be discussed before you write code.
- Never include secrets, real debug tokens, API keys, signing material, raw attestation reports, or App Check tokens in issues, pull requests, tests, or logs.

## Reporting a bug

Open a [bug report](https://github.com/lokeylabs/windows_app_attestation/issues/new?template=bug_report.md) and include:

- the package version, Flutter and Dart versions, and Windows version/build;
- whether the device has TPM 2.0 and VBS enabled;
- minimal steps to reproduce, expected behavior, and actual behavior;
- relevant error output with tokens, keys, and evidence removed.

## Requesting a feature

Open a [feature request](https://github.com/lokeylabs/windows_app_attestation/issues/new?template=feature_request.md) describing the use case, the proposed behavior, and any alternatives you considered.

## Development setup

Requirements: Flutter 3.44 or newer and Dart 3.12 or newer.

```shell
git clone https://github.com/lokeylabs/windows_app_attestation.git
cd windows_app_attestation
flutter pub get
cd example && flutter pub get && cd ..
```

## Checks to run before opening a pull request

Run these from the repository root:

```shell
dart format --output=none --set-exit-if-changed .
dart analyze --fatal-infos
flutter test
(cd example && dart format --output=none --set-exit-if-changed . && dart analyze && flutter test)
flutter pub publish --dry-run
```

The Dart tests mock the platform channel and HTTP transport, so they run on
any desktop platform. Building and running the example, and validating real
enclave evidence, requires Windows with the VBS enclave prerequisites:

```shell
cd example
flutter run -d windows
```

Add or update tests for any behavior you change. Keep public API changes
documented in `README.md` and `CHANGELOG.md`.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Keep each pull request focused on one change.
3. Use a clear title, for example `fix: reject expired gateway challenges`.
4. Fill in the pull request template, including how you tested the change.
5. Make sure GitHub Actions CI passes.

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE).

## Security issues

Please do not open a public issue for a suspected vulnerability. Contact the
maintainers through [Lokey Labs](https://lokeylabs.com) so it can be handled
privately.
