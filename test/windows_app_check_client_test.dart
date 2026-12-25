import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:windows_app_attestation/app_check.dart';

void main() {
  final challengeEndpoint = Uri.https('example.com', '/challenge');
  final verifyEndpoint = Uri.https('example.com', '/verify');
  const id = 'server-issued-1';
  final nonce = Uint8List.fromList(List.generate(32, (i) => i));
  final issued = jsonEncode({
    'challengeId': id,
    'challenge': base64Encode(nonce),
  });
  final report = Uint8List.fromList([4, 8, 12]);
  final expires = DateTime.now()
      .add(const Duration(minutes: 10))
      .millisecondsSinceEpoch;

  WindowsAppCheckClient makeClient(
    http.Client client, {
    WindowsReportCollector? collect,
    Duration reportTimeout = const Duration(seconds: 30),
  }) => WindowsAppCheckClient(
    client: client,
    challengeEndpoint: challengeEndpoint,
    verifyEndpoint: verifyEndpoint,
    collectReport: collect ?? (_) async => report,
    reportTimeout: reportTimeout,
  );

  test('wraps native collector errors without sending a report', () async {
    final client = makeClient(
      MockClient((request) async {
        expect(request.url, challengeEndpoint);
        return http.Response(issued, 200);
      }),
      collect: (_) => throw UnsupportedError('collector unavailable'),
    );
    await expectLater(
      client.fetchToken(),
      throwsA(
        isA<WindowsAppCheckException>().having(
          (error) => error.failure,
          'failure',
          WindowsAppCheckFailure.invalidLocalReport,
        ),
      ),
    );
  });

  test('bounds collection and discards a late report', () async {
    final pending = Completer<Uint8List>();
    var challengeRequests = 0;
    var collections = 0;
    final transport = MockClient((request) async {
      if (request.url == challengeEndpoint) {
        challengeRequests++;
        return http.Response(issued, 200);
      }
      return http.Response(
        jsonEncode({'token': 'fresh-token', 'expireTimeMillis': expires}),
        200,
      );
    });
    addTearDown(transport.close);
    final client = makeClient(
      transport,
      reportTimeout: const Duration(milliseconds: 30),
      collect: (_) async => ++collections == 1 ? pending.future : report,
    );
    final timesOut = throwsA(
      isA<WindowsAppCheckException>().having(
        (exception) => exception.failure,
        'failure',
        WindowsAppCheckFailure.timeout,
      ),
    );
    await expectLater(client.fetchToken(), timesOut);
    await expectLater(client.fetchToken(), timesOut);
    expect(challengeRequests, 1);

    pending.complete(report);
    await Future<void>.delayed(Duration.zero);
    expect((await client.fetchToken()).token, 'fresh-token');
    expect(challengeRequests, 2);
  });

  test('exchanges evidence without Firebase Auth credentials', () async {
    final visited = <Uri>[];
    final transport = MockClient((request) async {
      visited.add(request.url);
      expect(request.method, 'POST');
      expect(request.headers['authorization'], isNull);
      expect(request.followRedirects, isFalse);
      if (request.url == challengeEndpoint) {
        expect(jsonDecode(request.body), isEmpty);
        return http.Response(issued, 200);
      }
      expect(request.url, verifyEndpoint);
      expect(jsonDecode(request.body), {
        'challengeId': id,
        'report': base64Encode(report),
      });
      return http.Response(
        jsonEncode({'token': 'firebase-result', 'expireTimeMillis': expires}),
        200,
      );
    });
    addTearDown(transport.close);

    final token = await makeClient(
      transport,
      collect: (challenge) async {
        expect(challenge, nonce);
        return report;
      },
    ).fetchToken();

    expect(visited, [challengeEndpoint, verifyEndpoint]);
    expect(token.token, 'firebase-result');
    expect(token.expireTimeMillis, expires);
  });

  test(
    'refuses malformed challenges before collecting native evidence',
    () async {
      final transport = MockClient(
        (_) async => http.Response(
          jsonEncode({'challengeId': id, 'challenge': 'invalid'}),
          200,
        ),
      );
      addTearDown(transport.close);
      final client = makeClient(
        transport,
        collect: (_) async {
          fail('invalid challenge reached the native collector');
        },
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
    },
  );

  test(
    'refused raw evidence never turns into a token or logs a body',
    () async {
      final transport = MockClient((request) async {
        if (request.url == challengeEndpoint) return http.Response(issued, 200);
        return http.Response('backend-private-detail', 403);
      });
      addTearDown(transport.close);

      await expectLater(
        makeClient(transport).fetchToken(),
        throwsA(
          isA<WindowsAppCheckException>()
              .having((error) => error.statusCode, 'status', 403)
              .having(
                (error) => error.toString(),
                'message',
                isNot(contains('backend-private-detail')),
              ),
        ),
      );
    },
  );

  test('rejects expired tokens', () async {
    final transport = MockClient((request) async {
      if (request.url == challengeEndpoint) return http.Response(issued, 200);
      return http.Response(
        jsonEncode({'token': 'stale', 'expireTimeMillis': 1}),
        200,
      );
    });
    addTearDown(transport.close);

    await expectLater(
      makeClient(transport).fetchToken(),
      throwsA(
        isA<WindowsAppCheckException>().having(
          (error) => error.failure,
          'failure',
          WindowsAppCheckFailure.invalidResponse,
        ),
      ),
    );
  });

  test(
    'shares a pending exchange and starts a fresh one after failure',
    () async {
      final firstReport = Completer<Uint8List>();
      var challenges = 0;
      var collections = 0;
      final transport = MockClient((request) async {
        if (request.url == challengeEndpoint) {
          challenges++;
          return http.Response(issued, 200);
        }
        if (challenges == 1) return http.Response('', 403);
        return http.Response(
          jsonEncode({'token': 'firebase-result', 'expireTimeMillis': expires}),
          200,
        );
      });
      addTearDown(transport.close);
      final client = makeClient(
        transport,
        collect: (_) async => ++collections == 1 ? firstReport.future : report,
      );

      final first = client.fetchToken();
      expect(client.fetchToken(), same(first));
      final failed = expectLater(
        first,
        throwsA(isA<WindowsAppCheckException>()),
      );
      firstReport.complete(report);
      await failed;
      expect((await client.fetchToken()).token, 'firebase-result');
      expect(challenges, 2);
      expect(collections, 2);
    },
  );
}
