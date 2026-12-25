#ifndef WINDOWS_APP_ATTESTATION_PLUGIN_H_
#define WINDOWS_APP_ATTESTATION_PLUGIN_H_

#include <flutter_plugin_registrar.h>

#ifdef FLUTTER_PLUGIN_IMPL
#define WINDOWS_APP_ATTESTATION_EXPORT __declspec(dllexport)
#else
#define WINDOWS_APP_ATTESTATION_EXPORT __declspec(dllimport)
#endif

#ifdef __cplusplus
extern "C" {
#endif

WINDOWS_APP_ATTESTATION_EXPORT void
WindowsAppAttestationPluginRegisterWithRegistrar(
    FlutterDesktopPluginRegistrarRef registrar);

#ifdef __cplusplus
}
#endif

#endif  // WINDOWS_APP_ATTESTATION_PLUGIN_H_
