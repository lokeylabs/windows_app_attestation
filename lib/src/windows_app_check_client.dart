import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

/// Collects a native Windows report for a fresh challenge.
typedef WindowsReportCollector =
    Future<Uint8List> Function(Uint8List challenge);

/// A token issued by the relying backend after it verifies a Windows report.
final class WindowsAppCheckToken {
  const WindowsAppCheckToken._(this.token, this.expireTimeMillis);

  /// The App Check token to supply to the Firebase SDK.
  final String token;

  /// Firebase token expiration as Unix milliseconds.
  final int expireTimeMillis;
}

/// Errors safe to handle or log without printing credentials or evidence.
enum WindowsAppCheckFailure {
  /// The relying backend refused the request.
  rejected,

  /// The request could not reach the service.
  network,

  /// The service did not respond in time.
  timeout,

  /// The service returned a malformed response.
  invalidResponse,

  /// The locally collected attestation evidence did not match the protocol.
  invalidLocalReport,

  /// This package version does not implement the requested proof collection.
  /// Retrying cannot succeed.
  notImplemented,
}

/// An error during the pre-login exchange.
final class WindowsAppCheckException implements Exception {
  /// Creates an error with a stable failure classification.
  const WindowsAppCheckException(this.failure, {this.statusCode});

  /// The failure class.
  final WindowsAppCheckFailure failure;

  /// The HTTP status, when the backend refused the request.
  final int? statusCode;

  @override
  String toString() =>
      'WindowsAppCheckException(${failure.name}, status: $statusCode)';
}

/// Exchanges native Windows evidence before the first Firebase Auth request.
///
/// The caller owns [http.Client] and must close it when it is no longer
/// needed. The service verifies signed evidence and consumes the challenge
/// before issuing a Firebase App Check token.
final class WindowsAppCheckClient {
  /// Creates a client for the two HTTPS endpoints of one relying service.
  ///
  /// A timed-out native collector may still be running. The client waits for
  /// that collector to settle before starting a fresh exchange.
  WindowsAppCheckClient({
    required http.Client client,
    required Uri challengeEndpoint,
    required Uri verifyEndpoint,
    required this._collectReport,
    Duration requestTimeout = const Duration(seconds: 15),
    Duration reportTimeout = const Duration(seconds: 30),
  }) : _challengeEndpoint = challengeEndpoint,
       _reportTimeout = reportTimeout,
       _verifyEndpoint = verifyEndpoint,
       _transport = _WindowsAppCheckTransport(client, requestTimeout) {
    if (!_isSecureEndpoint(challengeEndpoint) ||
        !_isSecureEndpoint(verifyEndpoint) ||
        challengeEndpoint.origin != verifyEndpoint.origin) {
      throw ArgumentError('Use HTTPS endpoints on the same origin.');
    }
    if (reportTimeout <= Duration.zero) {
      throw ArgumentError.value(
        reportTimeout,
        'reportTimeout',
        'Must be positive.',
      );
    }
  }

  static const int _maxReportBytes = 64 * 1024;

  final Uri _challengeEndpoint;
  final Uri _verifyEndpoint;
  final WindowsReportCollector _collectReport;
  final Duration _reportTimeout;
  final _WindowsAppCheckTransport _transport;
  Future<WindowsAppCheckToken>? _inFlight;
  bool _reportPending = false;

  /// Requests a one-time challenge and returns the server-verified App Check
  /// token. This flow carries no Firebase Auth credential.
  /// Concurrent callers share one exchange. The next call after completion
  /// starts a new exchange with a fresh challenge.
  Future<WindowsAppCheckToken> fetchToken() =>
      _inFlight ??= _fetchToken().whenComplete(() => _inFlight = null);

  Future<WindowsAppCheckToken> _fetchToken() async {
    if (_reportPending) {
      throw const WindowsAppCheckException(WindowsAppCheckFailure.timeout);
    }
    final issued = await _transport.post(_challengeEndpoint, const {});
    final id = issued['challengeId'];
    final encoded = issued['challenge'];
    if (id is! String ||
        id.isEmpty ||
        id.length > 256 ||
        encoded is! String ||
        encoded.length != 44) {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidResponse,
      );
    }
    final Uint8List challenge;
    try {
      challenge = base64Decode(encoded);
    } on FormatException {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidResponse,
      );
    }
    if (challenge.length != 32) {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidResponse,
      );
    }

    final Uint8List report;
    try {
      _reportPending = true;
      report = await Future.sync(
        () => _collectReport(challenge),
      ).whenComplete(() => _reportPending = false).timeout(_reportTimeout);
    } on TimeoutException {
      throw const WindowsAppCheckException(WindowsAppCheckFailure.timeout);
    } on Object {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidLocalReport,
      );
    }
    if (report.isEmpty || report.length > _maxReportBytes) {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidLocalReport,
      );
    }

    final verified = await _transport.post(_verifyEndpoint, {
      'challengeId': id,
      'report': base64Encode(report),
    });
    return _readAppCheckToken(verified['token'], verified['expireTimeMillis']);
  }
}

/// A pre-login challenge for an Azure-backed relying service.
final class WindowsAzureChallenge {
  /// Creates a challenge issued by the public gateway.
  const WindowsAzureChallenge(this.id, this.nonce, this.expiresAtMs);

  /// Canonical base64url encoding of the 16-byte challenge ID, without padding.
  final String id;

  /// Base64URL encoding of the 32-byte relying-party nonce, without padding.
  final String nonce;

  /// Challenge expiration as Unix milliseconds.
  final int expiresAtMs;
}

/// Azure's verdict and a possession signature for the challenge.
///
/// This package cannot produce these values yet. The app's own
/// [WindowsAzureProofCollector] must supply them.
final class WindowsAzureProof {
  /// Creates the values returned by the app's native proof integration.
  const WindowsAzureProof({required this.verdict, required this.signature});

  /// The exact compact Azure Attestation JWT.
  final String verdict;

  /// Base64URL signature from the proof key, without padding.
  ///
  /// The gateway must check that the verdict attests this key. The client
  /// checks the encoding and length only.
  final String signature;
}

/// Obtains a challenge-bound verdict and signs with the proof key it attests.
///
/// The app supplies this collector. `WindowsAppAttestation.collectAzureProof`
/// matches the signature but is not implemented and always throws
/// [WindowsAppCheckFailure.notImplemented].
typedef WindowsAzureProofCollector =
    Future<WindowsAzureProof> Function(WindowsAzureChallenge challenge);

/// Opt-in client for the public HTTPS gateway that fronts an Azure verifier.
///
/// The caller owns [http.Client] and must close it when it is no longer
/// needed. The gateway owns service credentials. The collector owns native
/// proof production and never sends a raw enclave report to this client.
///
/// This package does not include a working collector, so this client cannot
/// mint a token without one supplied by the app. Use [WindowsAppCheckClient]
/// for the raw-report flow that the package does implement.
final class WindowsAzureAppCheckClient {
  /// Creates the client for the public single-endpoint gateway.
  ///
  /// [exchangeTimeout] bounds both HTTP calls and proof collection together.
  /// Omit it to use the sum of the individual timeouts.
  WindowsAzureAppCheckClient({
    required http.Client client,
    required Uri gatewayEndpoint,
    required this._collectProof,
    Map<String, String>? extraHeaders,
    Duration requestTimeout = const Duration(seconds: 15),
    Duration proofTimeout = const Duration(seconds: 30),
    Duration? exchangeTimeout,
  }) : _endpoint = gatewayEndpoint,
       _proofTimeout = proofTimeout,
       _exchangeTimeout = exchangeTimeout ?? requestTimeout * 2 + proofTimeout,
       _transport = _WindowsAppCheckTransport(
         client,
         requestTimeout,
         extraHeaders: extraHeaders,
       ) {
    if (!_isSecureEndpoint(gatewayEndpoint)) {
      throw ArgumentError('Use an HTTPS gateway endpoint.');
    }
    if (proofTimeout <= Duration.zero) {
      throw ArgumentError('Proof timeout must be positive.');
    }
    if (_exchangeTimeout <= Duration.zero) {
      throw ArgumentError('Exchange timeout must be positive.');
    }
  }

  static final _base64UrlValue = RegExp(r'^[A-Za-z0-9_-]+$');
  static final _jwt = RegExp(
    r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$',
  );
  static final _signature = RegExp(r'^[A-Za-z0-9_-]{342,683}$');
  static const int _maxVerdictLength = 16 * 1024;

  final Uri _endpoint;
  final WindowsAzureProofCollector _collectProof;
  final Duration _proofTimeout;
  final Duration _exchangeTimeout;
  final _WindowsAppCheckTransport _transport;
  Future<WindowsAppCheckToken>? _inFlight;
  bool _proofPending = false;

  /// Fetches a token without providing any Firebase or gateway credential.
  /// Concurrent calls share one challenge and proof exchange.
  ///
  /// A timed-out asynchronous proof may still be running. Its result is
  /// discarded, and attempts stay suppressed until that collector settles.
  Future<WindowsAppCheckToken> fetchToken() =>
      _inFlight ??= _fetchToken().whenComplete(() => _inFlight = null);

  Future<WindowsAppCheckToken> _fetchToken() async {
    if (_proofPending) {
      throw const WindowsAppCheckException(WindowsAppCheckFailure.timeout);
    }
    final elapsed = Stopwatch()..start();
    Duration remaining() {
      final timeLeft = _exchangeTimeout - elapsed.elapsed;
      if (timeLeft <= Duration.zero) {
        throw const WindowsAppCheckException(WindowsAppCheckFailure.timeout);
      }
      return timeLeft;
    }

    final issued = await _transport.post(_endpoint, const {
      'action': 'challenge',
    }, timeLeft: remaining());
    remaining();
    final id = issued['challengeId'];
    final nonce = issued['nonce'];
    final expiry = issued['expiresAtMs'];
    if (id is! String ||
        !_isCanonicalBase64Url(id, 22) ||
        nonce is! String ||
        !_isCanonicalBase64Url(nonce, 43) ||
        expiry is! int ||
        _hasExpired(expiry)) {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidResponse,
      );
    }
    final WindowsAzureProof proof;
    final proofBudget = remaining();
    try {
      _proofPending = true;
      proof =
          await Future.sync(
                () => _collectProof(WindowsAzureChallenge(id, nonce, expiry)),
              )
              .whenComplete(() => _proofPending = false)
              .timeout(
                proofBudget < _proofTimeout ? proofBudget : _proofTimeout,
              );
    } on TimeoutException {
      throw const WindowsAppCheckException(WindowsAppCheckFailure.timeout);
    } on Object catch (error) {
      // Keep a permanent gap distinguishable from a failed collection.
      if (error is WindowsAppCheckException &&
          error.failure == WindowsAppCheckFailure.notImplemented) {
        rethrow;
      }
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidLocalReport,
      );
    }
    remaining();
    if (_hasExpired(expiry)) {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidResponse,
      );
    }
    if (proof.verdict.length > _maxVerdictLength ||
        !_jwt.hasMatch(proof.verdict) ||
        !_signature.hasMatch(proof.signature)) {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidLocalReport,
      );
    }
    final verified = await _transport.post(_endpoint, {
      'action': 'token',
      'challengeId': id,
      'verdict': proof.verdict,
      'signature': proof.signature,
    }, timeLeft: remaining());
    remaining();
    return _readAppCheckToken(verified['token'], verified['expiresAtMs']);
  }

  static bool _isCanonicalBase64Url(String value, int encodedLength) {
    if (value.length != encodedLength || !_base64UrlValue.hasMatch(value)) {
      return false;
    }
    try {
      final decoded = base64Url.decode(base64Url.normalize(value));
      return base64Url.encode(decoded).replaceAll('=', '') == value;
    } on FormatException {
      return false;
    }
  }
}

bool _hasExpired(int expiry) => expiry <= DateTime.now().millisecondsSinceEpoch;

WindowsAppCheckToken _readAppCheckToken(Object? token, Object? expiry) {
  if (token is! String ||
      token.isEmpty ||
      token.trim() != token ||
      expiry is! int ||
      _hasExpired(expiry)) {
    throw const WindowsAppCheckException(
      WindowsAppCheckFailure.invalidResponse,
    );
  }
  return WindowsAppCheckToken._(token, expiry);
}

final class _WindowsAppCheckTransport {
  _WindowsAppCheckTransport(
    this._client,
    this._requestTimeout, {
    Map<String, String>? extraHeaders,
  }) : _extraHeaders = extraHeaders ?? const {} {
    if (_requestTimeout <= Duration.zero) {
      throw ArgumentError('Request timeout must be positive.');
    }
  }

  static const int _maxResponseBytes = 16 * 1024;
  final http.Client _client;
  final Duration _requestTimeout;
  final Map<String, String> _extraHeaders;

  Future<Map<String, Object?>> post(
    Uri endpoint,
    Map<String, Object?> data, {
    Duration? timeLeft,
  }) async {
    final abort = Completer<void>();
    final timeout = timeLeft != null && timeLeft < _requestTimeout
        ? timeLeft
        : _requestTimeout;
    try {
      return await _request(endpoint, data, abort.future).timeout(
        timeout,
        onTimeout: () {
          abort.complete();
          throw const WindowsAppCheckException(WindowsAppCheckFailure.timeout);
        },
      );
    } on http.ClientException {
      throw const WindowsAppCheckException(WindowsAppCheckFailure.network);
    } on FormatException {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidResponse,
      );
    }
  }

  Future<Map<String, Object?>> _request(
    Uri endpoint,
    Map<String, Object?> data,
    Future<void> abort,
  ) async {
    final request = http.AbortableRequest('POST', endpoint, abortTrigger: abort)
      ..followRedirects = false
      ..headers['content-type'] = 'application/json'
      ..headers['accept'] = 'application/json'
      ..headers.addAll(_extraHeaders)
      ..body = jsonEncode(data);
    final response = await _client.send(request);
    final body = BytesBuilder(copy: false);
    await for (final chunk in response.stream) {
      if (body.length + chunk.length > _maxResponseBytes) {
        throw const WindowsAppCheckException(
          WindowsAppCheckFailure.invalidResponse,
        );
      }
      body.add(chunk);
    }
    if (response.statusCode != 200) {
      throw WindowsAppCheckException(
        WindowsAppCheckFailure.rejected,
        statusCode: response.statusCode,
      );
    }
    final decoded = jsonDecode(utf8.decode(body.takeBytes()));
    if (decoded is! Map<String, Object?>) {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidResponse,
      );
    }
    return decoded;
  }
}

bool _isSecureEndpoint(Uri uri) =>
    uri.scheme == 'https' &&
    uri.host.isNotEmpty &&
    uri.userInfo.isEmpty &&
    !uri.hasFragment &&
    !uri.hasQuery;
