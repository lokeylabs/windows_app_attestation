# Windows App Attestation

| Layer | Owner |
| --- | --- |
| Platform client | `lib/windows_app_attestation.dart` exposes capability checks and raw report collection. |
| Native implementation | `windows/` owns enclave loading and the method channel. |
| Optional exchange | `lib/app_check.dart` provides the HTTP exchange and deadlines. The consumer supplies the relying service. |
| Sample enclave | `native/enclave/` shows the report protocol and build-time signing settings. |
| Example | `example/` owns the placeholder-driven integration demo and Firebase integration guidance. |

Verifier trust policy and token issuance belong to the consumer's backend. The package stores no tenant configuration or cloud credentials.
