import 'dart:async';
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:windows_app_attestation/app_check.dart';

void main() {
  final endpoint = Uri.https('gateway.example.test', '/attestation');
  final challengeId = List.filled(22, 'A').join();
  final nonce = List.filled(43, 'A').join();
  final signature = List.filled(342, 'A').join();
  final proof = WindowsAzureProof(
    verdict: 'header.payload.signature',
    signature: signature,
  );
  final expires = DateTime.now()
      .add(const Duration(minutes: 1))
      .millisecondsSinceEpoch;

  http.Response reply(Map<String, Object> json) =>
      http.Response(jsonEncode(json), 200);

  final challenge = {
    'challengeId': challengeId,
    'nonce': nonce,
    'expiresAtMs': expires,
  };
  final timesOut = throwsA(
    isA<WindowsAppCheckException>().having(
      (error) => error.failure,
      'failure',
      WindowsAppCheckFailure.timeout,
    ),
  );

  test(
    'uses one public HTTPS endpoint without gateway or Firebase headers',
    () async {
      final visited = <Map<String, Object?>>[];
      final transport = MockClient((request) async {
        expect(request.url, endpoint);
        expect(request.method, 'POST');
        expect(request.followRedirects, isFalse);
        expect(request.headers, isNot(contains('authorization')));
        expect(request.headers, isNot(contains('x-windows-gateway-caller')));
        final body = jsonDecode(request.body) as Map<String, Object?>;
        visited.add(body);
        return body['action'] == 'challenge'
            ? reply(challenge)
            : reply({'token': 'fixture-token', 'expiresAtMs': expires});
      });
      final client = WindowsAzureAppCheckClient(
        client: transport,
        gatewayEndpoint: endpoint,
        collectProof: (input) async {
          expect(input.id, challengeId);
          expect(input.nonce, nonce);
          expect(input.expiresAtMs, expires);
          return proof;
        },
      );

      final request = client.fetchToken();
      expect(client.fetchToken(), same(request));
      final accepted = await request;
      expect(accepted.token, 'fixture-token');
      expect(accepted.expireTimeMillis, expires);
      expect(visited, [
        {'action': 'challenge'},
        {
          'action': 'token',
          'challengeId': challengeId,
          'verdict': proof.verdict,
          'signature': signature,
        },
      ]);
    },
  );

  test('wraps native proof errors and allows a fresh challenge', () async {
    var challenges = 0;
    final client = WindowsAzureAppCheckClient(
      client: MockClient((request) async {
        expect(jsonDecode(request.body), {'action': 'challenge'});
        challenges++;
        return reply(challenge);
      }),
      gatewayEndpoint: endpoint,
      collectProof: (_) => throw StateError('collector unavailable'),
    );
    final invalidReport = throwsA(
      isA<WindowsAppCheckException>().having(
        (error) => error.failure,
        'failure',
        WindowsAppCheckFailure.invalidLocalReport,
      ),
    );
    await expectLater(client.fetchToken(), invalidReport);
    await expectLater(client.fetchToken(), invalidReport);
    expect(challenges, 2);
  });

  test(
    'reports an unimplemented collector and sends no token action',
    () async {
      final actions = <Object?>[];
      final client = WindowsAzureAppCheckClient(
        client: MockClient((request) async {
          final body = jsonDecode(request.body) as Map<String, Object?>;
          actions.add(body['action']);
          return reply(challenge);
        }),
        gatewayEndpoint: endpoint,
        collectProof: (_) async => throw const WindowsAppCheckException(
          WindowsAppCheckFailure.notImplemented,
        ),
      );
      await expectLater(
        client.fetchToken(),
        throwsA(
          isA<WindowsAppCheckException>().having(
            (error) => error.failure,
            'failure',
            WindowsAppCheckFailure.notImplemented,
          ),
        ),
      );
      expect(actions, ['challenge']);
    },
  );

  test(
    'never collects a proof for an invalid or stale issued challenge',
    () async {
      for (final invalid in [
        {...challenge, 'challengeId': 'invalid'},
        {...challenge, 'challengeId': '${challengeId.substring(1)}B'},
        {...challenge, 'nonce': '$nonce='},
        {...challenge, 'expiresAtMs': 1},
      ]) {
        final client = WindowsAzureAppCheckClient(
          client: MockClient((_) async => reply(invalid)),
          gatewayEndpoint: endpoint,
          collectProof: (_) async => throw StateError('called'),
        );
        await expectLater(
          client.fetchToken(),
          throwsA(
            isA<WindowsAppCheckException>().having(
              (error) => error.failure,
              'failure',
              WindowsAppCheckFailure.invalidResponse,
            ),
          ),
        );
      }
    },
  );

  test(
    'malformed or slow local proof never submits the token action',
    () async {
      var requests = 0;
      final transport = MockClient((_) async {
        requests++;
        return reply(challenge);
      });
      for (final (collector, failure) in [
        (
          (WindowsAzureChallenge _) async =>
              const WindowsAzureProof(verdict: 'wrong', signature: ''),
          WindowsAppCheckFailure.invalidLocalReport,
        ),
        (
          (WindowsAzureChallenge _) => Completer<WindowsAzureProof>().future,
          WindowsAppCheckFailure.timeout,
        ),
      ]) {
        final client = WindowsAzureAppCheckClient(
          client: transport,
          gatewayEndpoint: endpoint,
          collectProof: collector,
          proofTimeout: const Duration(milliseconds: 30),
        );
        await expectLater(
          client.fetchToken(),
          throwsA(
            isA<WindowsAppCheckException>().having(
              (error) => error.failure,
              'failure',
              failure,
            ),
          ),
        );
      }
      expect(requests, 2);
    },
  );

  test('rejects non-HTTPS endpoints and nonpositive deadlines', () {
    final transport = MockClient((_) async => reply(challenge));
    expect(
      () => WindowsAzureAppCheckClient(
        client: transport,
        gatewayEndpoint: Uri.http('gateway.example.test'),
        collectProof: (_) async => proof,
      ),
      throwsArgumentError,
    );
    expect(
      () => WindowsAzureAppCheckClient(
        client: transport,
        gatewayEndpoint: endpoint,
        collectProof: (_) async => proof,
        proofTimeout: Duration.zero,
      ),
      throwsArgumentError,
    );
    expect(
      () => WindowsAzureAppCheckClient(
        client: transport,
        gatewayEndpoint: endpoint,
        collectProof: (_) async => proof,
        exchangeTimeout: Duration.zero,
      ),
      throwsArgumentError,
    );
  });

  test('exchange deadline bounds a stalled challenge request', () async {
    var collected = false;
    final response = Completer<http.Response>();
    final client = WindowsAzureAppCheckClient(
      client: MockClient((_) => response.future),
      gatewayEndpoint: endpoint,
      collectProof: (_) async {
        collected = true;
        return proof;
      },
      exchangeTimeout: const Duration(milliseconds: 50),
    );

    await expectLater(client.fetchToken(), timesOut);
    response.complete(reply(challenge));
    await Future<void>.delayed(Duration.zero);
    expect(collected, isFalse);
  });

  test('a late proof cannot mint or overlap another proof attempt', () async {
    final requests = <Object?>[];
    final native = Completer<WindowsAzureProof>();
    var collectionCount = 0;
    final client = WindowsAzureAppCheckClient(
      client: MockClient((request) async {
        final body = jsonDecode(request.body) as Map<String, Object?>;
        final action = body['action'];
        requests.add(action);
        return action == 'challenge'
            ? reply(challenge)
            : reply({'token': 'fixture-token', 'expiresAtMs': expires});
      }),
      gatewayEndpoint: endpoint,
      collectProof: (_) {
        collectionCount++;
        return collectionCount == 1 ? native.future : Future.value(proof);
      },
      exchangeTimeout: const Duration(milliseconds: 200),
    );

    await expectLater(client.fetchToken(), timesOut);
    await expectLater(client.fetchToken(), timesOut);
    expect(collectionCount, 1);
    expect(requests, ['challenge']);
    native.complete(proof);
    await Future<void>.delayed(Duration.zero);
    expect(requests, ['challenge']);

    expect((await client.fetchToken()).token, 'fixture-token');
    expect(collectionCount, 2);
    expect(requests, ['challenge', 'challenge', 'token']);
  });

  test(
    'time spent collecting proof reduces the token request budget',
    () async {
      final requests = <Object?>[];
      final tokenResponse = Completer<http.Response>();
      final client = WindowsAzureAppCheckClient(
        client: MockClient((request) {
          final body = jsonDecode(request.body) as Map<String, Object?>;
          final action = body['action'];
          requests.add(action);
          return action == 'challenge'
              ? Future.value(reply(challenge))
              : tokenResponse.future;
        }),
        gatewayEndpoint: endpoint,
        collectProof: (_) =>
            Future.delayed(const Duration(milliseconds: 150), () => proof),
        requestTimeout: const Duration(seconds: 1),
        exchangeTimeout: const Duration(milliseconds: 500),
      );

      final elapsed = Stopwatch()..start();
      await expectLater(client.fetchToken(), timesOut);
      expect(requests, ['challenge', 'token']);
      expect(elapsed.elapsed, lessThan(const Duration(seconds: 1)));
      tokenResponse.complete(reply({'token': 'late', 'expiresAtMs': expires}));
    },
  );
}
