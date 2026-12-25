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
