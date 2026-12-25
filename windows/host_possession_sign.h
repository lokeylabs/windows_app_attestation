#ifndef WINDOWS_APP_ATTESTATION_HOST_POSSESSION_SIGN_H_
#define WINDOWS_APP_ATTESTATION_HOST_POSSESSION_SIGN_H_

#include <string>

namespace windows_app_attestation {

/// Signs [message] with the host TPM key and returns an unpadded base64url
/// PKCS#1 v1.5 RSA SHA-256 signature. The verifier checks key binding.
std::string SignAzurePossession(const std::wstring& enclave_path,
                                const std::string& message);

}  // namespace windows_app_attestation

#endif
