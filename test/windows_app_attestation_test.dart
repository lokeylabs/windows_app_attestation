import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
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
}
