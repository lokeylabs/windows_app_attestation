#include <windows.h>
#include <winenclaveapi.h>

#include "enclave_protocol.h"

namespace {

using windows_app_attestation::ReportExchange;
using windows_app_attestation::kChallengeSize;
using windows_app_attestation::kReportCapacity;

// The host starts a fresh enclave with one thread for each report.
std::uint8_t report[kReportCapacity];

}  // namespace

extern "C" BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID) { return TRUE; }

extern "C" __declspec(dllexport) LPVOID WINAPI CollectAttestationReport(
    LPVOID input) {
  if (!input) return nullptr;
  auto* const exchange = static_cast<ReportExchange*>(input);
  UINT8 report_data[ENCLAVE_REPORT_DATA_LENGTH] = {};
  if (FAILED(EnclaveCopyIntoEnclave(report_data, exchange->challenge,
                                   kChallengeSize))) {
    return nullptr;
  }

  UINT32 report_size = 0;
  const HRESULT result = EnclaveGetAttestationReport(
      report_data, report, static_cast<UINT32>(sizeof(report)), &report_size);
  if (FAILED(result) || report_size == 0 || report_size > sizeof(report)) {
    return nullptr;
  }
  if (FAILED(EnclaveCopyOutOfEnclave(exchange->report, report, report_size)) ||
      FAILED(EnclaveCopyOutOfEnclave(&exchange->report_size, &report_size,
                                    sizeof(report_size)))) {
    return nullptr;
  }
  return input;
}
