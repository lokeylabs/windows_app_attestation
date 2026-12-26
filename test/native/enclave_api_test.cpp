// Resolves the plugin's enclave functions against the real Windows exports.
//
// Fails when any of them is missing. It does not require VBS enclave support,
// which a CI machine may not have, and it does not load an enclave.

#include <cstdio>

#include "host_report.h"

int main() {
  const windows_app_attestation::EnclaveApi api;
  const auto report = [](const char* name, bool found) {
    std::printf("%-24s %s\n", name, found ? "found" : "MISSING");
  };
  report("IsEnclaveTypeSupported", api.IsSupported != nullptr);
  report("CreateEnclave", api.Create != nullptr);
  report("LoadEnclaveImageW", api.Load != nullptr);
  report("InitializeEnclave", api.Initialize != nullptr);
  report("CallEnclave", api.Call != nullptr);
  report("TerminateEnclave", api.Terminate != nullptr);
  report("DeleteEnclave", api.Delete != nullptr);
  std::printf("VBS enclaves reported as supported: %s\n",
              api.SupportsVbs() ? "yes" : "no");
  return api.HasExports() ? 0 : 1;
}
