# Firebase App Check integration

Keep sign-in inside the Windows app. Initialize Firebase Core, then register the provider before calling Firebase Auth for the first time. The relying service issues a challenge to a signed-out client and verifies evidence before it mints an App Check token. The challenge must not depend on a Firebase Auth session.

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

## Relying service contract

Both endpoints take JSON over HTTPS. Neither needs a Firebase Auth ID token, and the Flutter client follows no redirects. Use a same-origin endpoint pair for a single environment and Firebase project.

| Request | Successful response |
| --- | --- |
| `POST /challenge` with `{}` | HTTP 200 with `challengeId` (an opaque ID of at most 256 characters) and `challenge` (32 cryptographically random bytes in padded Base64). |
| `POST /verify` with `challengeId` and Base64 `report` | HTTP 200 with `token` and integer `expireTimeMillis` after verification and one-time consumption. |

The service owns issuance limits and short expiry, validates the report's trust, and atomically consumes the challenge before minting a Firebase App Check token for the allowed app ID. It must reject stale, replayed, debug, or untrusted evidence. Require no prior user identity, keep publisher credentials server-side, and return generic errors without tokens or reports. The relying service is a deployment dependency. This package implements the client exchange only.

## Production acceptance

- Install the release-signed MSIX on a clean, supported Windows device with VBS enabled, and verify the package integrity policy applies. MSIX integrity is checked locally by Windows.
- Before sign-in, get a single-use challenge from the relying service. The backend must use a trusted attestation verifier and validate its verdict, the challenge, the expected release enclave identity and minimum security version, and the required boot state. Reject debug or untrusted evidence and reused challenges.
- For a production flow that uses a protected proof key, generate a non-exportable key inside the enclave, bind its public key to the report, and verify proof of possession. The prototype currently binds the challenge only. It does not yet generate or bind this key.
- With a fresh local app state, confirm Firebase accepts a token issued after successful verification on the first in-app sign-in. Capture the result without recording tokens, keys or raw reports in application logs.
- Exercise unsupported hardware and verification failure while in monitoring. Complete this check on Windows before publishing or considering enforcement.

Remote evidence can establish the enclave and boot claims verified by the relying service. The Flutter host runs outside the enclave. Keep the token minting credentials on the backend.

[MSIX package signing](https://learn.microsoft.com/windows/msix/package/signing-package-overview) · [Azure Attestation VBS protocol](https://learn.microsoft.com/azure/attestation/virtualization-based-security-protocol)

## Azure-backed gateway

**This path cannot mint a token with the package alone.**
`WindowsAppAttestation.collectAzureProof` is not implemented and always fails
with `WindowsAppCheckFailure.notImplemented`. Use `WindowsAppCheckClient` as
shown above unless you have built your own Azure proof collector.

An app that has its own collector and a provisioned public relying gateway can
opt in with `WindowsAzureAppCheckClient`. Pass the public HTTPS gateway
endpoint and the collector, which receives the server's challenge ID, nonce,
and expiry. The collector must return the exact compact Azure verdict and a
possession signature from the key that the verdict attests. The package relays
those values through the gateway's challenge and token actions. An ordinary
host TPM key does not prove possession of an enclave key, so the gateway must
check the key binding.

Use the Azure client's `fetchToken` with the same pre-login Windows provider
registration shown above. The native app sends just the action payload. The
gateway stamps its own caller context and origin authentication after checking
admission. Keep the origin bearer, limiter configuration, and Firebase mint
credentials server-side.

Set `exchangeTimeout` to the maximum time the app is willing to wait for the
whole optional proof exchange during native sign-in. It covers the challenge
request, native proof collection and token request together. Keep proof
collection asynchronous, since a Dart timer cannot interrupt a blocked isolate.
If the deadline passes during collection, the client discards any late proof and
skips new exchanges until the original collector settles. The client reports a
typed timeout through the provider callback. Test that Firebase monitor mode
still permits ordinary native sign-in when that callback fails.

This package does not include the Azure proof producer or the gateway. A
producer needs the Azure TPM/VBS protocol and enclave-key proof binding before
it can return both values. Before activation,
complete the signed Windows acceptance above using the real gateway, Azure
provider, and Dev Firebase target. Verify that a refused or unavailable proof
still follows the application's monitor-only native sign-in behavior.
