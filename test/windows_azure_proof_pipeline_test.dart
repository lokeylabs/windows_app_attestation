import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:windows_app_attestation/app_check.dart';
import 'package:windows_app_attestation/src/windows_azure_proof_pipeline.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const challenge = WindowsAzureChallenge('challenge-id', 'nonce', 0);
  const enclavePath = r'C:\demo\proof.dll';
  const fixtureSignature = 'AQ';
  String unpadded(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');
  final header = unpadded(utf8.encode('{"alg":"RS256"}'));
  final claims = unpadded(utf8.encode('{"iss":"fixture"}'));
  final verdict = '$header.$claims.$fixtureSignature';
  const rejection = WindowsAppCheckFailure.invalidResponse;

  Matcher failsWith(WindowsAppCheckFailure failure) => throwsA(
    isA<WindowsAppCheckException>().having(
      (error) => error.failure,
      'failure',
      failure,
    ),
  );

  test('relays opaque data and signs the unpadded verdict digest', () async {
    const channel = MethodChannel('windows_app_attestation');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final mockSignature = 'A' * 342;
    messenger.setMockMethodCallHandler(channel, (call) async {
      expect(call.method, 'signAzurePossession');
      expect(call.arguments, {
        'enclavePath': enclavePath,
        'message':
            'st-appcheck-windows-prelogin-v1|${challenge.id}|${challenge.nonce}|'
            '${unpadded(sha256.convert(utf8.encode(verdict)).bytes)}',
      });
      return mockSignature;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    final messages = ['abc.def.ghi', '$header.$claims.AB', verdict];
    var round = 0;
    final pipeline = WindowsAzureProofPipeline(
      gatewayEndpoint: Uri.https('gateway.example.test', '/attestation'),
      postTpmRound:
          ({
            required gatewayEndpoint,
            required challengeId,
            required payload,
            headers,
          }) async {
            expect(challengeId, challenge.id);
            expect(utf8.decode(payload), round == 0 ? '' : messages[round - 1]);
            return utf8.encode(messages[round++]);
          },
    );

    final proof = await pipeline.collect(
      enclavePath: enclavePath,
      challenge: challenge,
    );
    expect(round, messages.length);
    expect(proof.verdict, verdict);
    expect(proof.signature, mockSignature);
  });

  Future<WindowsAzureProofPipeline> serve(
    Future<void> Function(HttpResponse) respond, {
    Duration timeout = const Duration(seconds: 10),
  }) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    server.listen((request) async {
      await request.drain<void>();
      await respond(request.response);
    });
    // TestWidgetsFlutterBinding answers every HttpClient request with an empty
    // 400, so restore the real client for the loopback relay server.
    final overrides = HttpOverrides.current;
    HttpOverrides.global = null;
    addTearDown(() => HttpOverrides.global = overrides);
    return WindowsAzureProofPipeline(
      gatewayEndpoint: Uri.parse('http://127.0.0.1:${server.port}/attestation'),
      requestTimeout: timeout,
    );
  }

  test('rejects an oversized chunked relay body without decoding it', () async {
    final pipeline = await serve((response) async {
      response.write('a' * (700 * 1024 + 1));
      await response.close();
    });
    await expectLater(
      pipeline.collect(enclavePath: enclavePath, challenge: challenge),
      failsWith(rejection),
    );
  });

  test('times out while waiting for the rest of a relay response', () async {
    final pipeline = await serve((response) async {
      response.write('{');
      await response.flush();
    }, timeout: const Duration(milliseconds: 150));
    await expectLater(
      pipeline.collect(enclavePath: enclavePath, challenge: challenge),
      failsWith(WindowsAppCheckFailure.timeout),
    );
  });

  test('rejects an explicit but malformed verdict', () async {
    final pipeline = await serve((response) async {
      response.write(jsonEncode({'verdict': '$verdict\n'}));
      await response.close();
    });
    await expectLater(
      pipeline.collect(enclavePath: enclavePath, challenge: challenge),
      failsWith(rejection),
    );
  });
}
