# Windows App Attestation example

A small Windows app that shows the full Firebase App Check integration with
`windows_app_attestation`, step by step.

## 1. The fake placeholder values

All configuration lives in [`lib/demo_config.dart`](lib/demo_config.dart).
Every value starts as an obvious **fake placeholder**:

| `--dart-define` name | Placeholder default | What to put there |
| --- | --- | --- |
| `BACKEND_BASE_URL` | `https://your-project.supabase.co/functions/v1` | Your backend base URL (for example your Supabase Edge Functions URL). |
| `BACKEND_PUBLISHABLE_KEY` | `YOUR_BACKEND_ANON_OR_API_KEY` | The public client key your backend expects (Supabase anon or publishable key). Never a server secret. |
| `FIREBASE_API_KEY` | `YOUR_FIREBASE_WEB_API_KEY` | Firebase app configuration. |
| `FIREBASE_PROJECT_ID` | `your-firebase-project` | Firebase project ID. |
| `FIREBASE_APP_ID` | `1:000000000000:web:exampleappcheckid` | The Firebase app ID of your Windows app. |
| `FIREBASE_MESSAGING_SENDER_ID` | `000000000000` | Firebase project number. |
| `APP_CHECK_DEBUG_TOKEN` | `00000000-0000-4000-8000-000000000000` | A debug token you registered in the Firebase console (dev/staging only). |
| `ENCLAVE_PATH` | `C:\path\to\your_signed_enclave.dll` | Absolute path to your signed enclave DLL (production attestation). |
| `APP_CHECK_ENV` | `dev` | `dev`, `staging`, or `production`. |
| `APP_CHECK_PROVIDER` | (from environment) | Optional override: `debug` or `attestation`. |
| `APP_CHECK_MONITORING` | `true` | `true` while your backend only monitors App Check; `false` once it enforces. |
| `APP_CHECK_CHALLENGE_PATH` | `/your-windows-verifier/challenge` | Path under `BACKEND_BASE_URL` where your verifier issues challenges (production). |
| `APP_CHECK_VERIFY_PATH` | `/your-windows-verifier/verify` | Path under `BACKEND_BASE_URL` where your verifier checks reports (production). |
| `PROTECTED_FUNCTION_PATH` | `/your-protected-function` | The protected function the example calls. |

Pass real values with `--dart-define` so they never need to be written into
the source:

```shell
flutter run -d windows \
  --dart-define=APP_CHECK_ENV=staging \
  --dart-define=BACKEND_BASE_URL=https://<your-project>.supabase.co/functions/v1 \
  --dart-define=BACKEND_PUBLISHABLE_KEY=<your-anon-or-publishable-key> \
  --dart-define=FIREBASE_API_KEY=<your-firebase-web-api-key> \
  --dart-define=FIREBASE_PROJECT_ID=<your-firebase-project-id> \
  --dart-define=FIREBASE_APP_ID=<your-windows-firebase-app-id> \
  --dart-define=FIREBASE_MESSAGING_SENDER_ID=<your-sender-id> \
  --dart-define=APP_CHECK_DEBUG_TOKEN=<your-registered-debug-token>
```

With the placeholders unchanged, the app runs in **placeholder mode**: it
lists the configuration and the steps, and makes no network calls.

## 2. What the integration does

[`lib/app_check_integration.dart`](lib/app_check_integration.dart) runs four
steps when you press **Run integration**:

1. **Configure the provider.** `dev` and `staging` use
   `WindowsDebugProvider(debugToken: ...)`. `production` uses
   `WindowsCustomProvider`, whose callback collects an enclave report
   (`WindowsAppCheckClient` + `WindowsAppAttestation.collectReport`) and sends
   it to your verifier. The package supplies neither the signed enclave nor
   the verifier. The example does not use the Azure path, which is
   [not implemented yet](../README.md#status-what-works-today).
   The provider is registered right after `Firebase.initializeApp` and before
   any Firebase Auth call.
2. **Fetch an App Check token** with `FirebaseAppCheck.instance.getToken()`.
3. **Call a protected Edge Function** with the token in the
   `X-Firebase-AppCheck` header.
4. **Handle unsupported devices and failures.** If no token is available and
   monitoring mode is on, the request is still sent without the header and the
   backend logs it. With monitoring off, the example does not send the
   request, because an enforcing backend would reject it.

For production attestation, also pass `APP_CHECK_ENV=production`,
`ENCLAVE_PATH`, `APP_CHECK_CHALLENGE_PATH`, and `APP_CHECK_VERIFY_PATH`. Your
verifier must implement the
[relying service contract](firebase_app_check.md#relying-service-contract).

## 3. Checks

```shell
dart format --output=none --set-exit-if-changed .
dart analyze
flutter test
```

On a supported Windows host, build and sign the report enclave and verify a
fresh report with your relying service before relying on the
[Firebase integration](firebase_app_check.md) in production.

Source and issues: <https://github.com/lokeylabs/windows_app_attestation>
