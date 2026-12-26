// Demo configuration for the windows_app_attestation example.
//
// Every value below is a FAKE placeholder. Nothing here is a real project,
// key, or token. Replace a placeholder in one of two ways:
//
//   1. Pass it at build or run time with --dart-define (recommended, keeps
//      real values out of source control):
//
//        flutter run -d windows \
//          --dart-define=APP_CHECK_ENV=staging \
//          --dart-define=BACKEND_BASE_URL=https://<your-project>.supabase.co/functions/v1 \
//          --dart-define=BACKEND_PUBLISHABLE_KEY=<your-anon-or-publishable-key> \
//          --dart-define=FIREBASE_API_KEY=<your-firebase-web-api-key> \
//          --dart-define=FIREBASE_PROJECT_ID=<your-firebase-project-id> \
//          --dart-define=FIREBASE_APP_ID=<your-windows-firebase-app-id> \
//          --dart-define=FIREBASE_MESSAGING_SENDER_ID=<your-sender-id> \
//          --dart-define=APP_CHECK_DEBUG_TOKEN=<your-registered-debug-token>
//
//   2. Edit the defaultValue strings in this file for a quick local try.
//
// While any required placeholder is still in place, the example runs in
// "placeholder mode": it shows the integration steps but makes no network
// calls and never contacts Firebase.
library;

/// Which deployment the example is pointed at.
///
/// Pass `--dart-define=APP_CHECK_ENV=dev|staging|production`.
enum DemoEnvironment {
  /// Local development. Uses the Firebase debug provider.
  dev,

  /// Pre-production testing. Uses the Firebase debug provider.
  staging,

  /// Released builds. Uses a signed enclave report and your own verifier.
  production,
}

/// How the Windows app obtains its App Check token.
enum DemoProviderKind {
  /// Firebase `WindowsDebugProvider` with a registered debug token.
  debugToken,

  /// `WindowsCustomProvider` backed by `collectReport` and your verifier.
  enclaveReport,
}

/// Fake backend base URL. Replace `your-project` with your own project.
const String demoBackendBaseUrl = String.fromEnvironment(
  'BACKEND_BASE_URL',
  defaultValue: 'https://your-project.supabase.co/functions/v1',
);

/// Fake public backend key (for Supabase, the anon or publishable key).
///
/// This is the key your backend expects from clients. Never put a service
/// role or other server secret in an app.
const String demoPublishableKey = String.fromEnvironment(
  'BACKEND_PUBLISHABLE_KEY',
  defaultValue: 'YOUR_BACKEND_ANON_OR_API_KEY',
);

/// Fake Firebase web API key from your Firebase app configuration.
const String demoFirebaseApiKey = String.fromEnvironment(
  'FIREBASE_API_KEY',
  defaultValue: 'YOUR_FIREBASE_WEB_API_KEY',
);

/// Fake Firebase project ID.
const String demoFirebaseProjectId = String.fromEnvironment(
  'FIREBASE_PROJECT_ID',
  defaultValue: 'your-firebase-project',
);

/// Fake Firebase app ID for the Windows app registration.
const String demoFirebaseAppId = String.fromEnvironment(
  'FIREBASE_APP_ID',
  defaultValue: '1:000000000000:web:exampleappcheckid',
);

/// Fake Firebase messaging sender ID (the project number).
const String demoFirebaseMessagingSenderId = String.fromEnvironment(
  'FIREBASE_MESSAGING_SENDER_ID',
  defaultValue: '000000000000',
);

/// Fake App Check debug token (a UUID v4).
///
/// Generate your own and register it in the Firebase console under
/// App Check > Apps > Manage debug tokens. Use it only in dev and staging.
const String demoDebugToken = String.fromEnvironment(
  'APP_CHECK_DEBUG_TOKEN',
  defaultValue: '00000000-0000-4000-8000-000000000000',
);

/// Fake absolute path to your signed report enclave DLL.
const String demoEnclavePath = String.fromEnvironment(
  'ENCLAVE_PATH',
  defaultValue: r'C:\path\to\your_signed_enclave.dll',
);

/// Path under [demoBackendBaseUrl] where your verifier issues challenges.
const String demoChallengePath = String.fromEnvironment(
  'APP_CHECK_CHALLENGE_PATH',
  defaultValue: '/your-windows-verifier/challenge',
);

/// Path under [demoBackendBaseUrl] where your verifier checks reports.
const String demoVerifyPath = String.fromEnvironment(
  'APP_CHECK_VERIFY_PATH',
  defaultValue: '/your-windows-verifier/verify',
);

/// Path of the protected Edge Function the example calls under
/// [demoBackendBaseUrl].
const String demoProtectedFunctionPath = String.fromEnvironment(
  'PROTECTED_FUNCTION_PATH',
  defaultValue: '/your-protected-function',
);

const String _environmentName = String.fromEnvironment(
  'APP_CHECK_ENV',
  defaultValue: 'dev',
);

const String _providerOverride = String.fromEnvironment('APP_CHECK_PROVIDER');

/// Whether the backend is in monitoring mode (the default here).
///
/// In monitoring mode a missing or invalid App Check token is logged by the
/// backend but the request is still served. Pass
/// `--dart-define=APP_CHECK_MONITORING=false` once your backend enforces.
const bool demoMonitoringMode = bool.fromEnvironment(
  'APP_CHECK_MONITORING',
  defaultValue: true,
);

/// The environment selected with `--dart-define=APP_CHECK_ENV=...`.
DemoEnvironment get demoEnvironment => switch (_environmentName) {
  'production' || 'prod' => DemoEnvironment.production,
  'staging' => DemoEnvironment.staging,
  _ => DemoEnvironment.dev,
};

/// The provider for [environment].
///
/// dev and staging use the debug token; production uses enclave reports, which
/// need your signed enclave image and your own verifier.
/// `--dart-define=APP_CHECK_PROVIDER=debug|attestation` overrides the choice.
DemoProviderKind providerFor(DemoEnvironment environment) {
  switch (_providerOverride) {
    case 'debug':
      return DemoProviderKind.debugToken;
    case 'attestation':
      return DemoProviderKind.enclaveReport;
  }
  return environment == DemoEnvironment.production
      ? DemoProviderKind.enclaveReport
      : DemoProviderKind.debugToken;
}

/// The endpoint where your verifier issues challenges.
Uri get demoChallengeEndpoint => _join(demoBackendBaseUrl, demoChallengePath);

/// The endpoint where your verifier checks reports and issues tokens.
Uri get demoVerifyEndpoint => _join(demoBackendBaseUrl, demoVerifyPath);

/// The protected Edge Function endpoint.
Uri get demoProtectedFunctionEndpoint =>
    _join(demoBackendBaseUrl, demoProtectedFunctionPath);

Uri _join(String base, String path) {
  final trimmedBase = base.replaceAll(RegExp(r'/+$'), '');
  final normalizedPath = path.startsWith('/') ? path : '/$path';
  return Uri.parse('$trimmedBase$normalizedPath');
}

/// Names of the configuration values that still hold their fake placeholder.
///
/// An empty list means the example has real values and may contact Firebase
/// and your backend.
List<String> placeholderSettings({DemoProviderKind? provider}) {
  final kind = provider ?? providerFor(demoEnvironment);
  final missing = <String>[
    if (demoBackendBaseUrl.contains('your-project')) 'BACKEND_BASE_URL',
    if (demoPublishableKey.startsWith('YOUR_')) 'BACKEND_PUBLISHABLE_KEY',
    if (demoFirebaseApiKey.startsWith('YOUR_')) 'FIREBASE_API_KEY',
    if (demoFirebaseProjectId == 'your-firebase-project') 'FIREBASE_PROJECT_ID',
    if (demoFirebaseAppId == '1:000000000000:web:exampleappcheckid')
      'FIREBASE_APP_ID',
  ];
  if (kind == DemoProviderKind.debugToken &&
      demoDebugToken == '00000000-0000-4000-8000-000000000000') {
    missing.add('APP_CHECK_DEBUG_TOKEN');
  }
  if (kind == DemoProviderKind.enclaveReport) {
    if (demoEnclavePath.contains(r'\path\to\')) missing.add('ENCLAVE_PATH');
    if (demoChallengePath.startsWith('/your-')) {
      missing.add('APP_CHECK_CHALLENGE_PATH');
    }
    if (demoVerifyPath.startsWith('/your-')) {
      missing.add('APP_CHECK_VERIFY_PATH');
    }
  }
  return missing;
}

/// Masks a key or token for display, keeping only a short prefix.
String maskForDisplay(String value) {
  if (value.isEmpty) return '(empty)';
  if (value.startsWith('YOUR_') || value.startsWith('00000000-0000')) {
    return '$value (placeholder)';
  }
  final visible = value.length <= 6 ? 2 : 6;
  return '${value.substring(0, visible)}…';
}
