#include "host_possession_sign.h"

#include "host_report.h"

#include <bcrypt.h>
#include <ncrypt.h>

#include <array>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "bcrypt.lib")

namespace windows_app_attestation {
namespace {

constexpr wchar_t kKeyName[] = L"st_appcheck_win_azure_cnf_v1";

std::runtime_error NcryptFailure(const char* operation, SECURITY_STATUS status) {
  std::ostringstream stream;
  stream << operation << " failed (" << status << ")";
  return std::runtime_error(stream.str());
}

std::string Base64UrlEncode(const std::vector<std::uint8_t>& bytes) {
  static constexpr char kAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  out.reserve(((bytes.size() + 2) / 3) * 4);
  std::size_t index = 0;
  while (index + 2 < bytes.size()) {
    const std::uint32_t block =
        (bytes[index] << 16) | (bytes[index + 1] << 8) | bytes[index + 2];
    out.push_back(kAlphabet[(block >> 18) & 0x3F]);
    out.push_back(kAlphabet[(block >> 12) & 0x3F]);
    out.push_back(kAlphabet[(block >> 6) & 0x3F]);
    out.push_back(kAlphabet[block & 0x3F]);
    index += 3;
  }
  if (index < bytes.size()) {
    const std::uint32_t block = bytes[index] << 16;
    out.push_back(kAlphabet[(block >> 18) & 0x3F]);
    if (index + 1 < bytes.size()) {
      const std::uint32_t padded = block | (bytes[index + 1] << 8);
      out.push_back(kAlphabet[(padded >> 12) & 0x3F]);
      out.push_back(kAlphabet[(padded >> 6) & 0x3F]);
    } else {
      out.push_back(kAlphabet[(block >> 12) & 0x3F]);
    }
  }
  return out;
}

NCRYPT_KEY_HANDLE OpenOrCreateProofKey() {
  NCRYPT_PROV_HANDLE provider = 0;
  SECURITY_STATUS status =
      NCryptOpenStorageProvider(&provider, MS_PLATFORM_CRYPTO_PROVIDER, 0);
  if (status != ERROR_SUCCESS) {
    throw NcryptFailure("NCryptOpenStorageProvider", status);
  }

  NCRYPT_KEY_HANDLE key = 0;
  status = NCryptOpenKey(provider, &key, kKeyName, 0, 0);
  if (status == NTE_BAD_KEYSET) {
    status = NCryptCreatePersistedKey(provider, &key, BCRYPT_RSA_ALGORITHM,
                                      kKeyName, 0, 0);
    if (status != ERROR_SUCCESS) {
      NCryptFreeObject(provider);
      throw NcryptFailure("NCryptCreatePersistedKey", status);
    }
    status = NCryptFinalizeKey(key, 0);
    if (status != ERROR_SUCCESS) {
      NCryptDeleteKey(key, 0);
      NCryptFreeObject(provider);
      throw NcryptFailure("NCryptFinalizeKey", status);
    }
  } else if (status != ERROR_SUCCESS) {
    NCryptFreeObject(provider);
    throw NcryptFailure("NCryptOpenKey", status);
  }

  NCryptFreeObject(provider);
  return key;
}

}  // namespace

std::string SignAzurePossession(const std::wstring& enclave_path,
                                const std::string& message) {
  const EnclaveApi api;
  if (!api.SupportsVbs()) {
    throw std::runtime_error("VBS enclaves are unavailable on this device.");
  }
  if (enclave_path.empty()) {
    throw std::invalid_argument("The enclave path must be absolute.");
  }

  if (message.size() > (std::numeric_limits<ULONG>::max)()) {
    throw std::invalid_argument("The possession message is too long.");
  }
  std::array<UCHAR, 32> digest{};
  const NTSTATUS hash_status = BCryptHash(
      BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
      reinterpret_cast<PUCHAR>(const_cast<char*>(message.data())),
      static_cast<ULONG>(message.size()), digest.data(),
      static_cast<ULONG>(digest.size()));
  if (!BCRYPT_SUCCESS(hash_status)) {
    throw NcryptFailure("BCryptHash", hash_status);
  }

  NCRYPT_KEY_HANDLE key = OpenOrCreateProofKey();
  BCRYPT_PKCS1_PADDING_INFO padding{};
  padding.pszAlgId = BCRYPT_SHA256_ALGORITHM;
  DWORD signature_size = 0;
  SECURITY_STATUS status = NCryptSignHash(
      key, &padding, digest.data(), static_cast<DWORD>(digest.size()), nullptr,
      0, &signature_size, NCRYPT_PAD_PKCS1_FLAG);
  if (status != ERROR_SUCCESS) {
    NCryptFreeObject(key);
    throw NcryptFailure("NCryptSignHash", status);
  }
  std::vector<std::uint8_t> signature(signature_size);
  status = NCryptSignHash(
      key, &padding, digest.data(), static_cast<DWORD>(digest.size()),
      signature.data(), signature_size, &signature_size, NCRYPT_PAD_PKCS1_FLAG);
  NCryptFreeObject(key);
  if (status != ERROR_SUCCESS) {
    throw NcryptFailure("NCryptSignHash", status);
  }
  signature.resize(signature_size);
  return Base64UrlEncode(signature);
}

}  // namespace windows_app_attestation
