#ifndef WINDOWS_APP_ATTESTATION_HOST_REPORT_H_
#define WINDOWS_APP_ATTESTATION_HOST_REPORT_H_

#include <windows.h>
#include <enclaveapi.h>

#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "enclave_protocol.h"

namespace windows_app_attestation {

template <typename Function>
Function ResolveExport(HMODULE module, const char* name) {
  if (!module) return nullptr;
  const FARPROC address = GetProcAddress(module, name);
  Function function = nullptr;
  static_assert(sizeof(function) == sizeof(address));
  std::memcpy(&function, &address, sizeof(function));
  return function;
}

// The API set that exports every enclave host function. kernel32.dll exports
// only some of them (LoadEnclaveImageW and CallEnclave are missing). Null when
// this Windows version does not have it. Loaded once and kept for the process.
inline HMODULE EnclaveModule() {
  static const HMODULE module =
      LoadLibraryExW(L"api-ms-win-core-enclave-l1-1-1.dll", nullptr,
                     LOAD_LIBRARY_SEARCH_SYSTEM32);
  return module;
}

struct EnclaveApi {
  HMODULE module = EnclaveModule();
  decltype(&::IsEnclaveTypeSupported) IsSupported =
      Find<decltype(IsSupported)>("IsEnclaveTypeSupported");
  decltype(&::CreateEnclave) Create = Find<decltype(Create)>("CreateEnclave");
  decltype(&::LoadEnclaveImageW) Load =
      Find<decltype(Load)>("LoadEnclaveImageW");
  decltype(&::InitializeEnclave) Initialize =
      Find<decltype(Initialize)>("InitializeEnclave");
  decltype(&::CallEnclave) Call = Find<decltype(Call)>("CallEnclave");
  decltype(&::TerminateEnclave) Terminate =
      Find<decltype(Terminate)>("TerminateEnclave");
  decltype(&::DeleteEnclave) Delete = Find<decltype(Delete)>("DeleteEnclave");

  // Whether Windows exports every enclave function this plugin calls.
  bool HasExports() const {
    return IsSupported && Create && Load && Initialize && Call && Terminate &&
           Delete;
  }

  // Whether Windows exports the enclave APIs and reports VBS enclave support.
  // This does not check for a TPM, for memory integrity (HVCI), or that a
  // signed enclave image can load.
  bool SupportsVbs() const {
    return HasExports() && IsSupported(ENCLAVE_TYPE_VBS);
  }

 private:
  template <typename Function>
  Function Find(const char* name) const {
    return ResolveExport<Function>(module, name);
  }
};

struct EnclaveCleanup {
  const EnclaveApi& api;
  bool initialized = false;

  void operator()(void* base) const noexcept {
    if (initialized) api.Terminate(base, TRUE);
    api.Delete(base);
  }
};

inline std::runtime_error Win32Failure(const char* operation) {
  const DWORD error = GetLastError();
  return std::runtime_error(std::string(operation) + " failed (" +
                            std::to_string(error) + ")");
}

inline std::vector<std::uint8_t> CollectReport(
    const std::wstring& enclave_path,
    const std::vector<std::uint8_t>& challenge) {
  if (challenge.size() != kChallengeSize) {
    throw std::invalid_argument("The server challenge must be 32 bytes.");
  }
  const EnclaveApi api;
  if (!api.SupportsVbs()) {
    throw std::runtime_error("VBS enclaves are unavailable on this device.");
  }
  ENCLAVE_CREATE_INFO_VBS create_info{};
  std::unique_ptr<void, EnclaveCleanup> enclave(
      api.Create(GetCurrentProcess(), nullptr, kEnclaveSize, 0,
                 ENCLAVE_TYPE_VBS, &create_info, sizeof(create_info), nullptr),
      EnclaveCleanup{api});
  if (!enclave) throw Win32Failure("CreateEnclave");
  if (!api.Load(enclave.get(), enclave_path.c_str())) {
    throw Win32Failure("LoadEnclaveImageW");
  }

  ENCLAVE_INIT_INFO_VBS init_info{sizeof(ENCLAVE_INIT_INFO_VBS), 1};
  if (!api.Initialize(GetCurrentProcess(), enclave.get(), &init_info,
                      sizeof(init_info), nullptr)) {
    throw Win32Failure("InitializeEnclave");
  }
  enclave.get_deleter().initialized = true;

  const auto routine = ResolveExport<LPENCLAVE_ROUTINE>(
      static_cast<HMODULE>(enclave.get()), "CollectAttestationReport");
  if (!routine) throw Win32Failure("GetProcAddress");

  auto exchange = std::make_unique<ReportExchange>();
  for (std::size_t index = 0; index < kChallengeSize; ++index) {
    exchange->challenge[index] = challenge[index];
  }
  void* result = nullptr;
  if (!api.Call(routine, exchange.get(), TRUE, &result)) {
    throw Win32Failure("CallEnclave");
  }
  if (result != exchange.get() || exchange->report_size == 0 ||
      exchange->report_size > kReportCapacity) {
    throw std::runtime_error("The enclave could not produce a report.");
  }
  return {exchange->report, exchange->report + exchange->report_size};
}

}  // namespace windows_app_attestation

#endif
