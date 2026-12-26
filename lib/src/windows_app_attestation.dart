import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'windows_app_check_client.dart';

/// Collects a VBS enclave report. The caller's backend verifies the report.
final class WindowsAppAttestation {
  /// Creates a client that uses the registered Windows plugin.
  const WindowsAppAttestation();

  static const _channel = MethodChannel('windows_app_attestation');

  /// Whether Windows exposes the VBS enclave APIs that [collectReport] calls.
  ///
  /// This checks API availability only. It does not check for a usable TPM,
  /// that a signed enclave image exists or loads, or that a verifier would
  /// accept its report. A device that returns true can still fail in
  /// [collectReport]. Returns false on every platform other than Windows.
  Future<bool> isSupported() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.windows) return false;
    return await _channel.invokeMethod<bool>('isSupported') ?? false;
  }

  /// Collects a raw report for a fresh, 32-byte server-issued [challenge].
  ///
  /// [enclavePath] must be the absolute path of your application-controlled,
  /// signed report enclave. The result is evidence and requires verification
  /// by your backend before use.
  Future<Uint8List> collectReport({
    required String enclavePath,
    required Uint8List challenge,
  }) async {
    if (challenge.length != 32) {
      throw ArgumentError.value(
        challenge.length,
        'challenge.length',
        'The server challenge must contain exactly 32 bytes.',
      );
    }
    if (enclavePath.trim().isEmpty) {
      throw ArgumentError.value(
        enclavePath,
        'enclavePath',
        'Must not be empty.',
      );
    }
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.windows) {
      throw UnsupportedError('VBS enclave attestation requires Windows.');
    }
    final report = await _channel.invokeMethod<Uint8List>(
      'collectReport',
      <String, Object>{'enclavePath': enclavePath, 'challenge': challenge},
    );
    if (report == null || report.isEmpty) {
      throw PlatformException(
        code: 'empty_report',
        message: 'The native Windows plugin returned no evidence.',
      );
    }
    return report;
  }

  /// Not implemented. On Windows this always throws a
  /// `WindowsAppCheckException` with `WindowsAppCheckFailure.notImplemented`,
  /// without contacting [gatewayEndpoint] or calling native code.
  ///
  /// An Azure verdict needs a native exchange that collects TPM and enclave
  /// evidence, and a possession signature needs a key that lives in the
  /// enclave. This package has neither yet. Use [collectReport] with
  /// `WindowsAppCheckClient`, or pass your own collector to
  /// `WindowsAzureAppCheckClient`.
  ///
  /// Throws an [UnsupportedError] on every platform other than Windows.
  Future<WindowsAzureProof> collectAzureProof({
    required Uri gatewayEndpoint,
    required String enclavePath,
    required WindowsAzureChallenge challenge,
    Map<String, String>? extraHeaders,
  }) async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.windows) {
      throw UnsupportedError('Azure proof collection requires Windows.');
    }
    throw const WindowsAppCheckException(WindowsAppCheckFailure.notImplemented);
  }
}
