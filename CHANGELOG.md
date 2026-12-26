## 0.1.0-dev.5

- **Breaking:** `collectAzureProof` now fails at once on Windows with the new `WindowsAppCheckFailure.notImplemented`, without network or native calls. Earlier versions posted an empty payload and echoed each relay response back. They never collected TPM or enclave evidence, so they could not produce a verdict.
- **Breaking:** Add `WindowsAppCheckFailure.notImplemented`. Exhaustive switches over `WindowsAppCheckFailure` need a new case. `WindowsAzureAppCheckClient` passes this failure through instead of reporting `invalidLocalReport`.
- Remove the native `signAzurePossession` call. It signed with an ordinary host TPM key, not an enclave key, so it was not an enclave possession proof. Versions up to 0.1.0-dev.4 could create a persisted key named `st_appcheck_win_azure_cnf_v1`; this version neither uses nor deletes it.
- Fix `isSupported()` returning false, and `collectReport` failing, on Windows 11 PCs that report VBS enclave support. The plugin looked up every enclave function in `kernel32.dll`, which does not export all of them there. It now uses the `api-ms-win-core-enclave-l1-1-1.dll` API set.
- Document that `isSupported()` checks only that Windows has the VBS enclave APIs and reports VBS enclave support, not that there is a usable TPM, that memory integrity (HVCI) is on, or that your signed enclave loads.
- State at the top of the README that the Azure path cannot mint a token yet, and what does work: `collectReport` with `WindowsAppCheckClient`, using your own signed enclave image and verifier.
- Switch the example's production provider from the Azure path to `collectReport`. `APP_CHECK_CHALLENGE_PATH` and `APP_CHECK_VERIFY_PATH` replace `APP_CHECK_GATEWAY_PATH`.
- Remove the unused `crypto` dependency.
- Add the GitHub Actions CI workflow: format, analyze, and test, plus a Windows job that checks the enclave functions resolve and compiles the plugin.

## 0.1.0-dev.4

- Open-source the package at <https://github.com/lokeylabs/windows_app_attestation> and link the repository and issue tracker from pub.dev.
- Rewrite the example around clearly marked fake placeholder values with `--dart-define` overrides.
- Show the full integration in the example: debug-token provider for dev/staging, TPM/Azure attestation provider for production, fetching an App Check token, sending `X-Firebase-AppCheck` to a protected Edge Function, and handling unsupported devices in monitoring mode.
- Add example tests, contributor guidelines, issue and pull request templates, and GitHub Actions CI.
- Make the example a standalone package outside the monorepo workspace.

## 0.1.0-dev.3

- Restore the real HTTP client in the Azure proof pipeline relay tests so the oversized-body, timeout, and malformed-verdict cases reach the loopback relay instead of the widget-test HTTP mock.

## 0.1.0-dev.2

- Add the `app-check` topic and package screenshot metadata.
- Clarify Firebase App Check, Supabase, and custom backend positioning in the package description and README.

## 0.1.0-dev.1

- Add Windows VBS capability checks and challenge-bound report collection.
- Keep the platform API independent of Firebase, Azure, and backend SDKs.
- Provide opt-in App Check exchange clients with configurable request and collection deadlines.
- Include a capability example, a sample enclave, and verifier integration guidance.
