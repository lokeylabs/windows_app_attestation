import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'windows_app_check_client.dart';
import 'windows_azure_proof_pipeline.dart';

/// Collects a VBS enclave report. The caller's backend verifies the report.
final class WindowsAppAttestation {
  /// Creates a client that uses the registered Windows plugin.
  const WindowsAppAttestation();

  static const _channel = MethodChannel('windows_app_attestation');

  /// Whether this Windows device has the required VBS enclave APIs available.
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

  /// Collects an Azure verdict and enclave possession proof for a gateway
  /// challenge. Requires TPM 2.0, VBS, and a signed release enclave.
  Future<WindowsAzureProof> collectAzureProof({
    required Uri gatewayEndpoint,
    required String enclavePath,
    required WindowsAzureChallenge challenge,
    Map<String, String>? extraHeaders,
  }) async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.windows) {
      throw UnsupportedError('Azure proof collection requires Windows.');
    }
    return WindowsAzureProofPipeline(
      gatewayEndpoint: gatewayEndpoint,
      extraHeaders: extraHeaders,
    ).collect(enclavePath: enclavePath, challenge: challenge);
  }
}
