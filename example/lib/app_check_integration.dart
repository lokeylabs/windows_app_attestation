// The integration this example demonstrates, in four steps:
//
//   1. Configure the provider before the first Firebase Auth call:
//        dev / staging -> WindowsDebugProvider(debugToken: ...)
//        production    -> WindowsCustomProvider backed by an enclave report
//                         and your own verifier
//   2. Fetch an App Check token from FirebaseAppCheck.
//   3. Attach it to a backend request as the `X-Firebase-AppCheck` header.
//   4. Handle unsupported devices and failures. In monitoring mode the
//      request is still sent (without a token) and the backend only logs it.
//
// The class takes its Firebase and backend calls as functions so the widget
// tests can exercise every branch without Firebase or a network.
library;

import 'dart:convert';

import 'package:firebase_app_check/firebase_app_check.dart';
import 'package:firebase_core/firebase_core.dart';
import 'package:http/http.dart' as http;
import 'package:windows_app_attestation/app_check.dart';
import 'package:windows_app_attestation/windows_app_attestation.dart';

import 'demo_config.dart';

/// Header that carries the App Check token to your backend.
const String appCheckHeaderName = 'X-Firebase-AppCheck';

/// One line of the on-screen integration log.
final class DemoLogEntry {
  const DemoLogEntry(this.step, this.message, {this.isProblem = false});

  final String step;
  final String message;
  final bool isProblem;
}

/// Result of calling the protected backend function.
final class ProtectedCallResult {
  const ProtectedCallResult({
    required this.statusCode,
    required this.sentAppCheckToken,
    required this.body,
  });

  final int statusCode;
  final bool sentAppCheckToken;
  final String body;

  bool get ok => statusCode >= 200 && statusCode < 300;
}

/// Runs the Windows App Check integration for the example.
final class AppCheckIntegration {
  AppCheckIntegration({
    required this.httpClient,
    WindowsAppAttestation attestation = const WindowsAppAttestation(),
    Future<void> Function(FirebaseOptions options)? initializeFirebase,
    Future<void> Function(WindowsAppCheckProvider provider)? activateAppCheck,
    Future<String?> Function()? readAppCheckToken,
  }) : _attestation = attestation,
       _initializeFirebase = initializeFirebase ?? _defaultInitializeFirebase,
       _activateAppCheck = activateAppCheck ?? _defaultActivateAppCheck,
       _readAppCheckToken = readAppCheckToken ?? _defaultReadAppCheckToken;

  final http.Client httpClient;
  final WindowsAppAttestation _attestation;
  final Future<void> Function(FirebaseOptions options) _initializeFirebase;
  final Future<void> Function(WindowsAppCheckProvider provider)
  _activateAppCheck;
  final Future<String?> Function() _readAppCheckToken;

  static Future<void> _defaultInitializeFirebase(FirebaseOptions options) =>
      Firebase.initializeApp(options: options);

  static Future<void> _defaultActivateAppCheck(
    WindowsAppCheckProvider provider,
  ) => FirebaseAppCheck.instance.activate(providerWindows: provider);

  static Future<String?> _defaultReadAppCheckToken() =>
      FirebaseAppCheck.instance.getToken();

  /// Step 0. Whether Windows exposes the VBS enclave APIs.
  ///
  /// This does not prove that your signed enclave loads on this device.
  Future<bool> hasEnclaveApis() async {
    try {
      return await _attestation.isSupported();
    } on Object {
      return false;
    }
  }

  /// Step 1. Initializes Firebase and registers the Windows provider.
  ///
  /// Call this right after `Firebase.initializeApp` and before the first
  /// Firebase Auth call.
  Future<void> configureProvider(DemoProviderKind kind) async {
    await _initializeFirebase(
      const FirebaseOptions(
        apiKey: demoFirebaseApiKey,
        appId: demoFirebaseAppId,
        messagingSenderId: demoFirebaseMessagingSenderId,
        projectId: demoFirebaseProjectId,
      ),
    );

    final WindowsAppCheckProvider provider;
    switch (kind) {
      case DemoProviderKind.debugToken:
        // Dev and staging only. The debug token must be registered in the
        // Firebase console. Never ship it in production.
        provider = const WindowsDebugProvider(debugToken: demoDebugToken);
      case DemoProviderKind.enclaveReport:
        // Production. Your verifier issues a challenge, the plugin collects a
        // report from your signed enclave, and your verifier checks it and
        // mints the App Check token. You supply the enclave and the verifier.
        final reportClient = WindowsAppCheckClient(
          client: httpClient,
          challengeEndpoint: demoChallengeEndpoint,
          verifyEndpoint: demoVerifyEndpoint,
          collectReport: (challenge) => _attestation.collectReport(
            enclavePath: demoEnclavePath,
            challenge: challenge,
          ),
        );
        provider = WindowsCustomProvider(
          fetchToken: () async {
            final result = await reportClient.fetchToken();
            return CustomAppCheckToken(
              token: result.token,
              expireTimeMillis: result.expireTimeMillis,
            );
          },
        );
    }
    await _activateAppCheck(provider);
  }

  /// Step 2. Fetches the current App Check token, or null if none is
  /// available (unsupported device, rejected evidence, network failure).
  Future<String?> fetchAppCheckToken() async {
    try {
      final token = await _readAppCheckToken();
      return (token == null || token.isEmpty) ? null : token;
    } on Object {
      return null;
    }
  }

  /// Step 3. Calls a protected Edge Function with the App Check token.
  ///
  /// Step 4. If [appCheckToken] is null and [monitoringMode] is true, the
  /// request is still sent without the header. If monitoring is off, the
  /// call is refused locally because an enforcing backend would reject it.
  Future<ProtectedCallResult?> callProtectedFunction({
    required String? appCheckToken,
    required bool monitoringMode,
  }) async {
    if (appCheckToken == null && !monitoringMode) return null;
    final response = await httpClient.post(
      demoProtectedFunctionEndpoint,
      headers: {
        'apikey': demoPublishableKey,
        'Authorization': 'Bearer $demoPublishableKey',
        'Content-Type': 'application/json',
        if (appCheckToken != null) appCheckHeaderName: appCheckToken,
      },
      body: jsonEncode(const <String, Object?>{}),
    );
    return ProtectedCallResult(
      statusCode: response.statusCode,
      sentAppCheckToken: appCheckToken != null,
      body: response.body,
    );
  }

  /// Runs steps 0 to 4 and returns a log for the UI.
  Future<List<DemoLogEntry>> run() async {
    final log = <DemoLogEntry>[];
    final environment = demoEnvironment;
    final kind = providerFor(environment);
    final providerLabel = kind == DemoProviderKind.debugToken
        ? 'debug token (WindowsDebugProvider)'
        : 'enclave report (WindowsCustomProvider)';
    log.add(
      DemoLogEntry(
        'Config',
        'Environment ${environment.name}: $providerLabel. '
            'Monitoring mode ${demoMonitoringMode ? 'on' : 'off'}.',
      ),
    );

    final placeholders = placeholderSettings(provider: kind);
    if (placeholders.isNotEmpty) {
      log.add(
        DemoLogEntry(
          'Placeholder mode',
          'Still using fake values for: ${placeholders.join(', ')}. '
              'Pass real values with --dart-define (see '
              'example/lib/demo_config.dart). No network calls were made.',
        ),
      );
      return log;
    }

    final supported = await hasEnclaveApis();
    log.add(
      DemoLogEntry(
        'Device',
        supported
            ? 'VBS enclave APIs available. Enclave loading is not checked.'
            : 'VBS enclave APIs unavailable on this device.',
        isProblem: !supported && kind == DemoProviderKind.enclaveReport,
      ),
    );

    try {
      await configureProvider(kind);
      log.add(DemoLogEntry('Provider', 'Registered $providerLabel.'));
    } on Object catch (error) {
      log.add(
        DemoLogEntry(
          'Provider',
          'Provider setup failed: ${error.runtimeType}.',
          isProblem: true,
        ),
      );
    }

    final token = await fetchAppCheckToken();
    log.add(
      DemoLogEntry(
        'Token',
        token == null
            ? 'No App Check token available.'
            : 'Got an App Check token (${token.length} characters, not shown).',
        isProblem: token == null,
      ),
    );

    if (token == null && demoMonitoringMode) {
      log.add(
        const DemoLogEntry(
          'Monitoring',
          'Monitoring mode: continuing without a token. The backend logs '
              'the missing token instead of rejecting the request.',
        ),
      );
    }

    try {
      final result = await callProtectedFunction(
        appCheckToken: token,
        monitoringMode: demoMonitoringMode,
      );
      if (result == null) {
        log.add(
          const DemoLogEntry(
            'Request',
            'Enforcement mode: request not sent because there is no token.',
            isProblem: true,
          ),
        );
      } else {
        log.add(
          DemoLogEntry(
            'Request',
            'POST $demoProtectedFunctionEndpoint -> HTTP '
                '${result.statusCode}'
                '${result.sentAppCheckToken ? ' with' : ' without'} '
                '$appCheckHeaderName.',
            isProblem: !result.ok,
          ),
        );
      }
    } on Object catch (error) {
      log.add(
        DemoLogEntry(
          'Request',
          'Backend request failed: ${error.runtimeType}.',
          isProblem: true,
        ),
      );
    }
    return log;
  }
}
