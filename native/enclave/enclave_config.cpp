#include <winenclave.h>

#include "enclave_protocol.h"

// Prototype identifiers. A production verifier must allowlist its own signed
// enclave identity and minimum security version.
extern "C" const IMAGE_ENCLAVE_CONFIG __enclave_config = {
    sizeof(IMAGE_ENCLAVE_CONFIG),
    IMAGE_ENCLAVE_MINIMUM_CONFIG_SIZE,
    0,  // Signed image policy flags. This release sample uses no debug flag.
    0, 0, 0,
    {0x50, 0x23, 0xe1, 0x33, 0x6d, 0x7a, 0x40, 0x22,
     0x90, 0x16, 0x59, 0x1e, 0x82, 0x2d, 0xf6, 0xc4},
    {0x0c, 0xd7, 0x3f, 0x21, 0x50, 0x11, 0x40, 0x65,
     0x89, 0x32, 0x59, 0x46, 0xb1, 0x0c, 0x92, 0x0a},
    1, 1,
    windows_app_attestation::kEnclaveSize,
    1,
    IMAGE_ENCLAVE_FLAG_PRIMARY_IMAGE,
};
