import 'dart:async';
import 'dart:convert';
import 'dart:typed_data' show BytesBuilder;

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import 'windows_app_check_client.dart';

/// Posts opaque TPM protocol bytes through the public gateway during an
/// active challenge. The gateway relays to Azure server-side.
typedef WindowsAzureTpmRoundPoster =
    Future<Uint8List> Function({
      required Uri gatewayEndpoint,
      required String challengeId,
      required Uint8List payload,
      Map<String, String>? headers,
    });

/// Signs the possession message for a verdict with the corresponding proof key.
typedef WindowsAzurePossessionSigner =
    Future<String> Function({
      required String enclavePath,
      required String challengeId,
      required String nonceBase64Url,
      required String verdict,
    });

/// Collects an Azure verdict (via TPM relay rounds) and a possession signature.
final class WindowsAzureProofPipeline {
  const WindowsAzureProofPipeline({
    required this.gatewayEndpoint,
    this.extraHeaders,
    WindowsAzureTpmRoundPoster? postTpmRound,
    this.signPossession = _signPossessionDefault,
    this.requestTimeout = const Duration(seconds: 10),
  }) : _postTpmRound = postTpmRound;

  static const _maxTpmBytes = 512 * 1024;
  // The relay accepts up to 700,000 characters plus its JSON envelope.
  static const _maxRelayResponseBytes = 700 * 1024;
  static final _invalidBase64Url = RegExp(r'[^A-Za-z0-9_-]');

  final Uri gatewayEndpoint;
  final Map<String, String>? extraHeaders;
  final WindowsAzureTpmRoundPoster? _postTpmRound;
  final WindowsAzurePossessionSigner signPossession;

  /// Total time allowed for one request and its response in the default relay.
  final Duration requestTimeout;

  WindowsAzureTpmRoundPoster get postTpmRound =>
      _postTpmRound ?? _postTpmRoundDefault;

  Future<WindowsAzureProof> collect({
    required String enclavePath,
    required WindowsAzureChallenge challenge,
  }) async {
    final verdict = await _exchangeTpmVerdict(challenge.id);
    final signature = await signPossession(
      enclavePath: enclavePath,
      challengeId: challenge.id,
      nonceBase64Url: challenge.nonce,
      verdict: verdict,
    );
    return WindowsAzureProof(verdict: verdict, signature: signature);
  }

  Future<String> _exchangeTpmVerdict(String challengeId) async {
    var payload = Uint8List(0);
    for (var round = 0; round < 8; round++) {
      final response = await postTpmRound(
        gatewayEndpoint: gatewayEndpoint,
        challengeId: challengeId,
        payload: payload,
        headers: extraHeaders,
      );
      if (response.isEmpty || response.length > _maxTpmBytes) {
        throw const WindowsAppCheckException(
          WindowsAppCheckFailure.invalidLocalReport,
        );
      }
      final maybeJwt = utf8.decode(response, allowMalformed: true);
      if (_looksLikeAzureVerdict(maybeJwt)) {
        return maybeJwt;
      }
      payload = response;
    }
    throw const WindowsAppCheckException(
      WindowsAppCheckFailure.invalidLocalReport,
    );
  }

  static bool _looksLikeAzureVerdict(String value) {
    final parts = value.split('.');
    if (parts.length != 3 ||
        parts.any(
          (part) =>
              part.isEmpty ||
              part.length >= 12 * 1024 ||
              _invalidBase64Url.hasMatch(part),
        )) {
      return false;
    }
    try {
      final decoded = parts
          .map((part) => base64Url.decode(base64Url.normalize(part)))
          .toList(growable: false);
      for (var i = 0; i < parts.length; i++) {
        if (_encodeWithoutPadding(decoded[i]) != parts[i]) return false;
      }
      final header = jsonDecode(utf8.decode(decoded[0]));
      final claims = jsonDecode(utf8.decode(decoded[1]));
      if (header is! Map<String, Object?> || claims is! Map<String, Object?>) {
        return false;
      }
      final algorithm = header['alg'];
      return algorithm is String && algorithm.isNotEmpty && algorithm != 'none';
    } on FormatException {
      return false;
    }
  }

  Future<Uint8List> _postTpmRoundDefault({
    required Uri gatewayEndpoint,
    required String challengeId,
    required Uint8List payload,
    Map<String, String>? headers,
  }) async {
    if (payload.length > _maxTpmBytes) {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidLocalReport,
      );
    }
    final client = http.Client();
    final abort = Completer<void>();
    try {
      final request =
          http.AbortableRequest(
              'POST',
              gatewayEndpoint,
              abortTrigger: abort.future,
            )
            ..followRedirects = false
            ..headers['content-type'] = 'application/json'
            ..headers['accept'] = 'application/json'
            ..headers.addAll(headers ?? const {})
            ..body = jsonEncode({
              'action': 'tpm',
              'challengeId': challengeId,
              'data': base64Url.encode(payload),
            });
      final body = await _readRelayResponse(
        client,
        request,
      ).timeout(requestTimeout);
      final decoded = jsonDecode(utf8.decode(body));
      if (decoded is! Map<String, Object?>) {
        throw const WindowsAppCheckException(
          WindowsAppCheckFailure.invalidResponse,
        );
      }
      final data = decoded['data'];
      final verdict = decoded['verdict'];
      if (decoded.containsKey('verdict')) {
        if (verdict is String && _looksLikeAzureVerdict(verdict)) {
          return Uint8List.fromList(utf8.encode(verdict));
        }
        throw const WindowsAppCheckException(
          WindowsAppCheckFailure.invalidResponse,
        );
      }
      if (data is! String || data.isEmpty || data.length > 700000) {
        throw const WindowsAppCheckException(
          WindowsAppCheckFailure.invalidResponse,
        );
      }
      final bytes = base64Url.decode(base64Url.normalize(data));
      if (bytes.length > _maxTpmBytes) {
        throw const WindowsAppCheckException(
          WindowsAppCheckFailure.invalidResponse,
        );
      }
      return bytes;
    } on WindowsAppCheckException {
      rethrow;
    } on TimeoutException {
      throw const WindowsAppCheckException(WindowsAppCheckFailure.timeout);
    } on FormatException {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidResponse,
      );
    } on Object {
      throw const WindowsAppCheckException(WindowsAppCheckFailure.network);
    } finally {
      abort.complete();
      client.close();
    }
  }

  static Future<Uint8List> _readRelayResponse(
    http.Client client,
    http.AbortableRequest request,
  ) async {
    final response = await client.send(request);
    if (response.statusCode != 200) {
      throw WindowsAppCheckException(
        WindowsAppCheckFailure.rejected,
        statusCode: response.statusCode,
      );
    }
    if ((response.contentLength ?? 0) > _maxRelayResponseBytes) {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidResponse,
      );
    }
    final body = BytesBuilder(copy: false);
    await for (final chunk in response.stream) {
      if (chunk.length > _maxRelayResponseBytes - body.length) {
        throw const WindowsAppCheckException(
          WindowsAppCheckFailure.invalidResponse,
        );
      }
      body.add(chunk);
    }
    return body.takeBytes();
  }

  static String _encodeWithoutPadding(List<int> bytes) =>
      base64Url.encode(bytes).replaceAll('=', '');

  static Future<String> _signPossessionDefault({
    required String enclavePath,
    required String challengeId,
    required String nonceBase64Url,
    required String verdict,
  }) async {
    final digest = _encodeWithoutPadding(
      sha256.convert(utf8.encode(verdict)).bytes,
    );
    final message =
        'st-appcheck-windows-prelogin-v1|$challengeId|$nonceBase64Url|$digest';
    final signature = await const _PossessionSignerChannel().sign(
      enclavePath: enclavePath,
      message: message,
    );
    return signature;
  }
}

final class _PossessionSignerChannel {
  const _PossessionSignerChannel();

  static const _channel = MethodChannel('windows_app_attestation');

  Future<String> sign({
    required String enclavePath,
    required String message,
  }) async {
    final result = await _channel.invokeMethod<Object?>('signAzurePossession', {
      'enclavePath': enclavePath,
      'message': message,
    });
    if (result is! String || result.length < 342) {
      throw const WindowsAppCheckException(
        WindowsAppCheckFailure.invalidLocalReport,
      );
    }
    return result;
  }
}
