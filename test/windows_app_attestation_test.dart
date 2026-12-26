import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:windows_app_attestation/app_check.dart';
import 'package:windows_app_attestation/windows_app_attestation.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('windows_app_attestation');
  const client = WindowsAppAttestation();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  setUp(() {
    debugDefaultTargetPlatformOverride = TargetPlatform.windows;
  });
  tearDown(() {
    debugDefaultTargetPlatformOverride = null;
    messenger.setMockMethodCallHandler(channel, null);
  });

  test('reports unavailability on another platform without a plugin', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.linux;
    expect(await client.isSupported(), isFalse);
  });

  test('passes device capability through from Windows', () async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'isSupported');
      return true;
    });
    expect(await client.isSupported(), isTrue);
  });

  test(
    'rejects a challenge with the wrong length before invoking Windows',
    () async {
      await expectLater(
        client.collectReport(
          enclavePath: r'C:\demo\enclave.dll',
          challenge: Uint8List(31),
        ),
        throwsArgumentError,
      );
    },
  );

  test(
    'passes the server challenge through and returns the evidence',
    () async {
      final challenge = Uint8List.fromList(List.generate(32, (index) => index));
      final report = Uint8List.fromList([1, 2, 3]);
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'collectReport');
        expect(call.arguments, {
          'enclavePath': r'C:\demo\enclave.dll',
          'challenge': challenge,
        });
        return report;
      });
      expect(
        await client.collectReport(
          enclavePath: r'C:\demo\enclave.dll',
          challenge: challenge,
        ),
        report,
      );
    },
  );

  group('collectAzureProof', () {
    final gateway = Uri.https('gateway.example.test', '/attestation');
    const challenge = WindowsAzureChallenge('challenge-id', 'nonce', 0);

    test('fails as not implemented without network or native calls', () async {
      final nativeCalls = <String>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        nativeCalls.add(call.method);
        return null;
      });
      final requests = <Uri>[];

      await http.runWithClient(
        () => expectLater(
          client.collectAzureProof(
            gatewayEndpoint: gateway,
            enclavePath: r'C:\demo\enclave.dll',
            challenge: challenge,
          ),
          throwsA(
            isA<WindowsAppCheckException>().having(
              (error) => error.failure,
              'failure',
              WindowsAppCheckFailure.notImplemented,
            ),
          ),
        ),
        () => MockClient((request) async {
          requests.add(request.url);
          return http.Response('', 500);
        }),
      );

      expect(requests, isEmpty);
      expect(nativeCalls, isEmpty);
    });

    test('is unsupported on another platform', () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.linux;
      await expectLater(
        client.collectAzureProof(
          gatewayEndpoint: gateway,
          enclavePath: r'C:\demo\enclave.dll',
          challenge: challenge,
        ),
        throwsUnsupportedError,
      );
    });
  });
}
