import 'dart:convert';

import 'package:firebase_app_check/firebase_app_check.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:windows_app_attestation_example/app_check_integration.dart';
import 'package:windows_app_attestation_example/demo_config.dart';
import 'package:windows_app_attestation_example/main.dart';

void main() {
  group('demo configuration', () {
    test('ships obvious fake placeholders by default', () {
      expect(
        demoBackendBaseUrl,
        'https://your-project.supabase.co/functions/v1',
      );
      expect(demoFirebaseAppId, '1:000000000000:web:exampleappcheckid');
      expect(demoPublishableKey, 'YOUR_BACKEND_ANON_OR_API_KEY');
      expect(demoDebugToken, '00000000-0000-4000-8000-000000000000');
    });

    test('defaults to dev with the debug-token provider', () {
      expect(demoEnvironment, DemoEnvironment.dev);
      expect(providerFor(DemoEnvironment.dev), DemoProviderKind.debugToken);
      expect(providerFor(DemoEnvironment.staging), DemoProviderKind.debugToken);
      expect(
        providerFor(DemoEnvironment.production),
        DemoProviderKind.enclaveReport,
      );
    });

    test('monitoring mode is on by default', () {
      expect(demoMonitoringMode, isTrue);
    });

    test('reports every placeholder that still needs a real value', () {
      expect(
        placeholderSettings(provider: DemoProviderKind.debugToken),
        containsAll(<String>[
          'BACKEND_BASE_URL',
          'BACKEND_PUBLISHABLE_KEY',
          'FIREBASE_API_KEY',
          'FIREBASE_PROJECT_ID',
          'FIREBASE_APP_ID',
          'APP_CHECK_DEBUG_TOKEN',
        ]),
      );
      expect(
        placeholderSettings(provider: DemoProviderKind.enclaveReport),
        containsAll(<String>[
          'ENCLAVE_PATH',
          'APP_CHECK_CHALLENGE_PATH',
          'APP_CHECK_VERIFY_PATH',
        ]),
      );
    });

    test('builds verifier and function URLs under the backend base', () {
      expect(
        demoChallengeEndpoint.toString(),
        'https://your-project.supabase.co/functions/v1/'
        'your-windows-verifier/challenge',
      );
      expect(
        demoVerifyEndpoint.toString(),
        'https://your-project.supabase.co/functions/v1/'
        'your-windows-verifier/verify',
      );
      expect(
        demoProtectedFunctionEndpoint.toString(),
        'https://your-project.supabase.co/functions/v1/'
        'your-protected-function',
      );
    });

    test('masks keys for display', () {
      expect(
        maskForDisplay('YOUR_BACKEND_ANON_OR_API_KEY'),
        contains('placeholder'),
      );
      expect(maskForDisplay('abcdef1234567890'), 'abcdef…');
    });
  });

  group('protected backend request', () {
    test('attaches the App Check token as X-Firebase-AppCheck', () async {
      late http.Request captured;
      final integration = AppCheckIntegration(
        httpClient: MockClient((request) async {
          captured = request;
          return http.Response('{"ok":true}', 200);
        }),
      );

      final result = await integration.callProtectedFunction(
        appCheckToken: 'app-check-token',
        monitoringMode: true,
      );

      expect(result, isNotNull);
      expect(result!.ok, isTrue);
      expect(result.sentAppCheckToken, isTrue);
      expect(captured.method, 'POST');
      expect(captured.url, demoProtectedFunctionEndpoint);
      expect(captured.headers[appCheckHeaderName], 'app-check-token');
      expect(captured.headers['apikey'], demoPublishableKey);
      expect(jsonDecode(captured.body), isEmpty);
    });

    test('monitoring mode still sends the request without a token', () async {
      late http.Request captured;
      final integration = AppCheckIntegration(
        httpClient: MockClient((request) async {
          captured = request;
          return http.Response('{}', 200);
        }),
      );

      final result = await integration.callProtectedFunction(
        appCheckToken: null,
        monitoringMode: true,
      );

      expect(result!.sentAppCheckToken, isFalse);
      expect(captured.headers.containsKey(appCheckHeaderName), isFalse);
    });

    test('enforcement mode skips the request when there is no token', () async {
      var calls = 0;
      final integration = AppCheckIntegration(
        httpClient: MockClient((request) async {
          calls++;
          return http.Response('{}', 200);
        }),
      );

      final result = await integration.callProtectedFunction(
        appCheckToken: null,
        monitoringMode: false,
      );

      expect(result, isNull);
      expect(calls, 0);
    });
  });

  group('provider configuration', () {
    test('dev and staging register the debug-token provider', () async {
      WindowsAppCheckProvider? registered;
      final integration = AppCheckIntegration(
        httpClient: MockClient((_) async => http.Response('{}', 200)),
        initializeFirebase: (_) async {},
        activateAppCheck: (provider) async => registered = provider,
      );

      await integration.configureProvider(DemoProviderKind.debugToken);

      expect(registered, isA<WindowsDebugProvider>());
      expect((registered! as WindowsDebugProvider).debugToken, demoDebugToken);
    });

    test('production registers the custom enclave report provider', () async {
      WindowsAppCheckProvider? registered;
      final integration = AppCheckIntegration(
        httpClient: MockClient((_) async => http.Response('{}', 200)),
        initializeFirebase: (_) async {},
        activateAppCheck: (provider) async => registered = provider,
      );

      await integration.configureProvider(DemoProviderKind.enclaveReport);

      expect(registered, isA<WindowsCustomProvider>());
    });

    test('production exchanges an enclave report for a token', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      debugDefaultTargetPlatformOverride = TargetPlatform.windows;
      const channel = MethodChannel('windows_app_attestation');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'collectReport');
        return Uint8List.fromList([1, 2, 3]);
      });
      addTearDown(() {
        debugDefaultTargetPlatformOverride = null;
        messenger.setMockMethodCallHandler(channel, null);
      });
      final expiry = DateTime.now()
          .add(const Duration(minutes: 5))
          .millisecondsSinceEpoch;
      final visited = <Uri>[];
      WindowsAppCheckProvider? registered;
      final integration = AppCheckIntegration(
        httpClient: MockClient((request) async {
          visited.add(request.url);
          return http.Response(
            jsonEncode(
              request.url == demoChallengeEndpoint
                  ? {
                      'challengeId': 'challenge-id',
                      'challenge': base64Encode(Uint8List(32)),
                    }
                  : {'token': 'fixture-token', 'expireTimeMillis': expiry},
            ),
            200,
          );
        }),
        initializeFirebase: (_) async {},
        activateAppCheck: (provider) async => registered = provider,
      );

      await integration.configureProvider(DemoProviderKind.enclaveReport);
      final token = await (registered! as WindowsCustomProvider).fetchToken();

      expect(token.token, 'fixture-token');
      expect(token.expireTimeMillis, expiry);
      expect(visited, [demoChallengeEndpoint, demoVerifyEndpoint]);
    });

    test('a failed token fetch is reported as no token', () async {
      final integration = AppCheckIntegration(
        httpClient: MockClient((_) async => http.Response('{}', 200)),
        readAppCheckToken: () async => throw StateError('unsupported'),
      );
      expect(await integration.fetchAppCheckToken(), isNull);
    });
  });

  test('placeholder mode makes no network calls', () async {
    var calls = 0;
    final integration = AppCheckIntegration(
      httpClient: MockClient((_) async {
        calls++;
        return http.Response('{}', 200);
      }),
      initializeFirebase: (_) async => fail('Firebase must not initialize'),
    );

    final log = await integration.run();

    expect(calls, 0);
    expect(log.map((entry) => entry.step), contains('Placeholder mode'));
  });

  testWidgets('shows the placeholder configuration and runs', (tester) async {
    await tester.pumpWidget(
      ExampleApp(
        integration: AppCheckIntegration(
          httpClient: MockClient((_) async => http.Response('{}', 200)),
        ),
      ),
    );

    expect(find.textContaining('fake placeholder values'), findsOneWidget);
    expect(find.text(demoBackendBaseUrl), findsOneWidget);

    await tester.tap(find.byKey(const Key('run-integration')));
    await tester.pumpAndSettle();

    expect(find.text('Placeholder mode'), findsOneWidget);
  });
}
