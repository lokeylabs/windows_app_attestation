#ifndef WINDOWS_APP_ATTESTATION_ENCLAVE_PROTOCOL_H_
#define WINDOWS_APP_ATTESTATION_ENCLAVE_PROTOCOL_H_

#include <cstddef>
#include <cstdint>

namespace windows_app_attestation {

inline constexpr std::size_t kChallengeSize = 32;
inline constexpr std::size_t kReportCapacity = 64 * 1024;
inline constexpr std::size_t kEnclaveSize = 256 * 1024 * 1024;

struct ReportExchange {
  std::uint8_t challenge[kChallengeSize];
  std::uint32_t report_size;
  std::uint8_t report[kReportCapacity];
};

}  // namespace windows_app_attestation

#endif
