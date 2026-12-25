#include "include/windows_app_attestation/windows_app_attestation_plugin.h"

#include <flutter/method_channel.h>
#include <flutter/plugin_registrar_windows.h>
#include <flutter/standard_method_codec.h>

#include <filesystem>
#include <memory>
#include <string>
#include <variant>
#include <vector>

#include "host_possession_sign.h"
#include "host_report.h"

namespace {

using flutter::EncodableMap;
using flutter::EncodableValue;

class WindowsAppAttestationPlugin final : public flutter::Plugin {
 public:
  explicit WindowsAppAttestationPlugin(
      flutter::PluginRegistrarWindows* registrar)
      : channel_(registrar->messenger(), "windows_app_attestation",
                 &flutter::StandardMethodCodec::GetInstance()) {
    channel_.SetMethodCallHandler(
        [this](const auto& call, auto result) { Handle(call, *result); });
  }

  ~WindowsAppAttestationPlugin() override {
    channel_.SetMethodCallHandler(nullptr);
  }

 private:
  static void HandleSignPossession(
      const flutter::MethodCall<EncodableValue>& call,
      flutter::MethodResult<EncodableValue>& result) {
    const auto* const arguments = call.arguments();
    const auto* const fields = arguments ? std::get_if<EncodableMap>(arguments)
                                         : nullptr;
    if (!fields) {
      result.Error("invalid_arguments", "Expected enclave path and message.");
      return;
    }
    const auto path = fields->find(EncodableValue("enclavePath"));
    const auto message = fields->find(EncodableValue("message"));
    const auto* const enclave_path =
        path == fields->end() ? nullptr : std::get_if<std::string>(&path->second);
    const auto* const payload =
        message == fields->end() ? nullptr
                                 : std::get_if<std::string>(&message->second);
    if (!enclave_path || !payload || payload->empty()) {
      result.Error("invalid_arguments", "Expected enclave path and message.");
      return;
    }
    try {
      const auto native_path = std::filesystem::u8path(*enclave_path);
      if (!native_path.is_absolute()) {
        result.Error("invalid_arguments", "The enclave path must be absolute.");
        return;
      }
      result.Success(EncodableValue(windows_app_attestation::SignAzurePossession(
          native_path.wstring(), *payload)));
    } catch (const std::exception& error) {
      result.Error("signature_unavailable", error.what());
    }
  }

  void Handle(const flutter::MethodCall<EncodableValue>& call,
              flutter::MethodResult<EncodableValue>& result) {
    if (call.method_name() == "isSupported") {
      result.Success(
          EncodableValue(windows_app_attestation::EnclaveApi{}.SupportsVbs()));
      return;
    }
    if (call.method_name() == "signAzurePossession") {
      return HandleSignPossession(call, result);
    }
    if (call.method_name() != "collectReport") {
      result.NotImplemented();
      return;
    }

    const auto* const arguments = call.arguments();
    const auto* const fields = arguments ? std::get_if<EncodableMap>(arguments)
                                         : nullptr;
    if (!fields) {
      result.Error("invalid_arguments", "Expected a path and challenge.");
      return;
    }
    const auto path = fields->find(EncodableValue("enclavePath"));
    const auto nonce = fields->find(EncodableValue("challenge"));
    const auto* const enclave_path =
        path == fields->end() ? nullptr : std::get_if<std::string>(&path->second);
    const auto* const challenge = nonce == fields->end()
        ? nullptr
        : std::get_if<std::vector<std::uint8_t>>(&nonce->second);

    if (!enclave_path || !challenge ||
        challenge->size() != windows_app_attestation::kChallengeSize) {
      result.Error("invalid_arguments", "Expected a path and 32-byte challenge.");
      return;
    }

    try {
      const auto native_path = std::filesystem::u8path(*enclave_path);
      if (!native_path.is_absolute()) {
        result.Error("invalid_arguments", "The enclave path must be absolute.");
        return;
      }
      result.Success(EncodableValue(windows_app_attestation::CollectReport(
          native_path.wstring(), *challenge)));
    } catch (const std::exception& error) {
      result.Error("report_unavailable", error.what());
    }
  }

  flutter::MethodChannel<EncodableValue> channel_;
};

}  // namespace

void WindowsAppAttestationPluginRegisterWithRegistrar(
    FlutterDesktopPluginRegistrarRef registrar) {
  auto* const windows_registrar =
      flutter::PluginRegistrarManager::GetInstance()
          ->GetRegistrar<flutter::PluginRegistrarWindows>(registrar);
  windows_registrar->AddPlugin(
      std::make_unique<WindowsAppAttestationPlugin>(windows_registrar));
}
