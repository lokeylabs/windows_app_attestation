# Windows App Attestation

**A Flutter plugin for collecting challenge-bound Windows VBS enclave evidence.** Built by [Lokey Labs](https://lokeylabs.com) for apps that need their own backend to verify Windows evidence before issuing a credential. The verifier backend can be Firebase App Check, Supabase Edge Functions, or any custom verifier, and the core import requires no Firebase or Azure SDK.

Source, issues, and contributions: [github.com/lokeylabs/windows_app_attestation](https://github.com/lokeylabs/windows_app_attestation)

[Status](#status-what-works-today) · [Quick start](#quick-start) · [Example app](#example-app) · [Configuration](#configuration) · [Firebase App Check](#firebase-app-check) · [Security model](#security-model) · [Contributing](CONTRIBUTING.md)

## Status: what works today

> **The Azure path cannot mint a token yet.** `WindowsAppAttestation.collectAzureProof` is not implemented. On Windows it always throws a `WindowsAppCheckException` with `WindowsAppCheckFailure.notImplemented`. Do not register it as your production provider.

| Path | Status |
| --- | --- |
| `collectReport` with `WindowsAppCheckClient` | Implemented. **You supply** a signed enclave image and a verifier that checks its reports and issues tokens. |
| `collectAzureProof` | Not implemented. Fails at once, without network or native calls. |
| `WindowsAzureAppCheckClient` | The HTTP exchange works, but the package has no collector for it. It is usable only with your own Azure proof collector and gateway. |
| `isSupported` | Checks that Windows has the VBS enclave APIs and reports VBS enclave support. It does not check for a usable TPM, that memory integrity (HVCI) is on, or that your signed enclave loads. |

## Requirements

| Component | Requirement |
| --- | --- |
| SDK | Flutter 3.44 or newer and Dart 3.12 or newer |
| Windows | Windows 11 build 26100.2314 or later, or Windows Server 2025 or later, with the [VBS enclave prerequisites](https://learn.microsoft.com/windows/win32/trusted-execution/vbs-enclaves-dev-guide) |
| Enclave | An application-controlled, signed enclave DLL implementing the sample report protocol (see [Report enclave](#report-enclave) below) |
| Backend | A verifier that issues a fresh challenge, checks signed evidence, and consumes challenges once |

This is a prerelease. The example checks for the Windows APIs. A signed device run against your verifier is required to validate the whole chain.

## Quick start

```shell
flutter pub add windows_app_attestation:0.1.0-dev.5
```

### 1. Put your configuration in one place, with fake defaults

The [example](example/) keeps every integration value in [`example/lib/demo_config.dart`](example/lib/demo_config.dart). Each value starts as an obvious fake placeholder and can be overridden with `--dart-define`, so you can try real values without editing or committing them:

```dart
// Fake placeholders. Override any of them with --dart-define=NAME=value.
const demoBackendBaseUrl = String.fromEnvironment(
  'BACKEND_BASE_URL',
  defaultValue: 'https://your-project.supabase.co/functions/v1',
);
const demoPublishableKey = String.fromEnvironment(
  'BACKEND_PUBLISHABLE_KEY',
  defaultValue: 'YOUR_BACKEND_ANON_OR_API_KEY',
);
const demoFirebaseAppId = String.fromEnvironment(
  'FIREBASE_APP_ID',
  defaultValue: '1:000000000000:web:exampleappcheckid',
);
const demoDebugToken = String.fromEnvironment(
  'APP_CHECK_DEBUG_TOKEN',
  defaultValue: '00000000-0000-4000-8000-000000000000',
);
```

```shell
cd example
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

While any placeholder is still in place, the example runs in placeholder mode: it shows the steps and makes no network calls.

### 2. Choose the provider: debug token for dev/staging, enclave report for production

`APP_CHECK_ENV=dev` or `staging` registers Firebase's `WindowsDebugProvider` with your registered debug token. `APP_CHECK_ENV=production` registers a `WindowsCustomProvider` whose callback collects an enclave report and sends it to your verifier. Production needs two things this package does not provide: a signed enclave image and a verifier that checks its reports. Register the provider right after `Firebase.initializeApp` and before the first Firebase Auth call.

```dart
import 'package:firebase_app_check/firebase_app_check.dart';
import 'package:http/http.dart' as http;
import 'package:windows_app_attestation/app_check.dart';
import 'package:windows_app_attestation/windows_app_attestation.dart';

final transport = http.Client(); // Keep open for the app lifetime.

final WindowsAppCheckProvider windowsProvider;
if (demoEnvironment == DemoEnvironment.production) {
  final reportClient = WindowsAppCheckClient(
    client: transport,
    challengeEndpoint: demoChallengeEndpoint, // Your verifier.
    verifyEndpoint: demoVerifyEndpoint, // Your verifier.
    collectReport: (challenge) => const WindowsAppAttestation().collectReport(
      enclavePath: demoEnclavePath, // Your signed enclave.
      challenge: challenge,
    ),
  );
  windowsProvider = WindowsCustomProvider(
    fetchToken: () async {
      final result = await reportClient.fetchToken();
      return CustomAppCheckToken(
        token: result.token,
        expireTimeMillis: result.expireTimeMillis,
      );
    },
  );
} else {
  windowsProvider = const WindowsDebugProvider(debugToken: demoDebugToken);
}

await FirebaseAppCheck.instance.activate(providerWindows: windowsProvider);
```

See [Firebase App Check](#firebase-app-check) for the two endpoints your verifier exposes.

### 3. Fetch the App Check token and send it to your backend

Attach the token to requests to your Edge Functions or other backend as the `X-Firebase-AppCheck` header. If no token is available (unsupported device, rejected evidence, network failure) and your backend is in **monitoring mode**, still send the request: the backend logs the missing or invalid token instead of rejecting it.

```dart
String? appCheckToken;
try {
  appCheckToken = await FirebaseAppCheck.instance.getToken();
} on Object {
  appCheckToken = null; // Unsupported device or attestation failure.
}

const monitoringMode = true; // Backend logs, does not reject.
if (appCheckToken != null || monitoringMode) {
  await transport.post(
    Uri.parse('$demoBackendBaseUrl/your-protected-function'),
    headers: {
      'apikey': demoPublishableKey,
      'Authorization': 'Bearer $demoPublishableKey',
      'Content-Type': 'application/json',
      if (appCheckToken != null) 'X-Firebase-AppCheck': appCheckToken,
    },
  );
}
```

### Collecting raw evidence yourself

If your backend verifies raw enclave reports, use the core API. Get 32 fresh challenge bytes from your backend, then pass them and the absolute path to your signed enclave DLL to the plugin.

```dart
import 'dart:typed_data';

import 'package:windows_app_attestation/windows_app_attestation.dart';

Future<Uint8List?> collectWindowsEvidence({
  required String signedEnclavePath,
  required Uint8List serverChallenge,
}) async {
  const attestation = WindowsAppAttestation();
  if (!await attestation.isSupported()) return null;

  return attestation.collectReport(
    enclavePath: signedEnclavePath,
    challenge: serverChallenge,
  );
}
```

Send the report to the same verifier that issued the challenge. `isSupported()` only tells you that the Windows enclave APIs are available. It does not check for a TPM or memory integrity (HVCI), or load your enclave, so handle errors from `collectReport` even when it returns true.

### Attestation exchange

```text
 Verifier          Windows app          Verifier
 --------          -----------          --------
 Issue challenge → Collect evidence  → Verify & consume
 (fresh nonce)      (signed report)     (credential on success)
```

## Example app

[`example/`](example/) is a small Windows app that walks through the full integration and prints each step:

| File | What it shows |
| --- | --- |
| [`example/lib/demo_config.dart`](example/lib/demo_config.dart) | All fake placeholder values, their `--dart-define` names, environment and provider selection, and monitoring mode. |
| [`example/lib/app_check_integration.dart`](example/lib/app_check_integration.dart) | Provider setup, token fetch, the `X-Firebase-AppCheck` request, and unsupported-device / monitoring handling. |
| [`example/lib/main.dart`](example/lib/main.dart) | A screen listing the active configuration and a **Run integration** button. |
| [`example/test/example_integration_test.dart`](example/test/example_integration_test.dart) | Tests for placeholders, provider choice, the header, and monitoring mode. |
| [`example/firebase_app_check.md`](example/firebase_app_check.md) | The relying-service contract and production acceptance checks. |

## Configuration

The optional HTTP adapters in `package:windows_app_attestation/app_check.dart` accept named parameters. Pass the endpoints, transport, and collector owned by your app.

| Parameter | Default or requirement |
| --- | --- |
| `enclavePath`, `challenge` | Required by `collectReport`. Use an absolute signed DLL path and 32 server-generated bytes. |
| `client` | Required by either HTTP adapter. The caller closes it. |
| `challengeEndpoint`, `verifyEndpoint` | Required by `WindowsAppCheckClient`. Use HTTPS endpoints on one origin. |
| `collectReport`, `collectProof` | Supply the collector for your selected adapter. The package implements `collectReport` only. |
| `gatewayEndpoint` | Required by `WindowsAzureAppCheckClient`. Use your own public HTTPS relying gateway. |
| `requestTimeout` | 15 seconds per HTTP request in both adapters. |
| `reportTimeout` | 30 seconds for raw report collection. |
| `proofTimeout` | 30 seconds for your own Azure proof collector. |
| `exchangeTimeout` | Azure adapter only. Defaults to two request timeouts plus the proof timeout. |

Timeouts bound how long the caller waits. A collector that finishes late cannot complete the expired exchange. The clients wait for that collector to settle before starting another one.

## Firebase App Check

Install FlutterFire separately. Register [`WindowsCustomProvider`](https://pub.dev/documentation/firebase_app_check/latest/firebase_app_check/WindowsCustomProvider-class.html) in the Windows app before the first Firebase Auth call. The callback returns the token and expiry from your verifier. The same Flutter app can keep its provider selections on its other platforms.

Keep sign-in inside the Windows app. Initialize Firebase Core, then register the provider before calling Firebase Auth for the first time. The relying service issues a challenge to a signed-out client and verifies evidence before it mints an App Check token.

```dart
import 'package:firebase_app_check/firebase_app_check.dart';
import 'package:http/http.dart' as http;
import 'package:windows_app_attestation/app_check.dart';
import 'package:windows_app_attestation/windows_app_attestation.dart';

final transport = http.Client(); // Keep open for the app lifetime.
final windowsAppCheck = WindowsAppCheckClient(
  client: transport,
  challengeEndpoint: Uri.https('attestation.example.com', '/challenge'),
  verifyEndpoint: Uri.https('attestation.example.com', '/verify'),
  collectReport: (challenge) => const WindowsAppAttestation().collectReport(
    enclavePath: signedEnclavePath,
    challenge: challenge,
  ),
);

await FirebaseAppCheck.instance.activate(
  providerWindows: WindowsCustomProvider(
    fetchToken: () async {
      final result = await windowsAppCheck.fetchToken();
      return CustomAppCheckToken(
        token: result.token,
        expireTimeMillis: result.expireTimeMillis,
      );
    },
  ),
);
```

Your relying service should expose `POST /challenge` (returns `challengeId` and 32 random bytes as padded Base64) and `POST /verify` (accepts `challengeId` and a Base64 report, returns `token` and `expireTimeMillis` after one-time consumption). The core `windows_app_attestation` import has no Firebase or Azure SDK requirement.

## Security model

- The signed DLL and backend own trust. Set enclave identity, image and security versions, and debug policy when building and signing your enclave. Configure your verifier to check them. Flutter parameters cover the runtime paths, endpoints, transport, callbacks, and deadlines.
- The server owns challenges, expiry, replay prevention, rate limits, and any credential it issues. Keep service credentials on the server.
- A raw report is evidence for your verifier. Keep it out of logs and validate it before making an access decision.
- Debug tokens are for development and staging only. Never ship a debug token or the debug provider in a production build.

## Report enclave

The package ships a small reference enclave implementation (C++ sources and protocol header) that consumers adapt for production. Build, import-bind, and sign the image with the [Microsoft VBS enclave development guide](https://learn.microsoft.com/windows/win32/trusted-execution/vbs-enclaves-dev-guide). Add the plugin `windows/` directory to the enclave target include path for the shared protocol header. A normal Flutter plugin build does not build or sign the enclave; you supply a signed image your verifier trusts.

## Contributing and maintenance

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to open issues and pull requests, and run the checks locally:

```shell
dart format --output=none --set-exit-if-changed .
dart analyze --fatal-infos
flutter test
cd example && flutter test
```

Report bugs and request features on the [issue tracker](https://github.com/lokeylabs/windows_app_attestation/issues).

Before publishing a new version:

1. On supported Windows hardware, run tests and build the release example. Validate a signed enclave against a real verifier, including expired or replayed challenges.
2. Run `dart doc` and confirm package links work from an unauthenticated browser.
3. Run `flutter pub publish --dry-run` from this package directory and review the file list for secrets or private endpoints.
4. Publish the prerelease with an authorized publisher account on pub.dev.

MIT licensed. Copyright Lokey Labs, LLC.
