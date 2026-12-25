#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "esphome/components/web_server_base/web_server_base.h"

namespace esphome::nkpu_server {

/// The HTTP half of the result type, as in esp32-tang: a status and a body
/// for the caller to send. The NKPU protocol itself never uses this.
struct Result {
  int status;
  const char *content_type;
  std::string body;

  static Result text(int status, const char *message) { return {status, "text/plain", message}; }
};

struct NkpuServer;

/// Serves the management endpoints on web_server_base: /provision,
/// /activate, /deactivate, /wipe and /status. The NKPU protocol endpoints
/// are the DHCP ports themselves and are not HTTP. Runs in the httpd task.
class HttpHandler : public AsyncWebHandler {
 public:
  explicit HttpHandler(NkpuServer *server) : server_(server) {}

  bool canHandle(AsyncWebServerRequest *request) const override;
  void handleRequest(AsyncWebServerRequest *request) override;
  void handleBody(AsyncWebServerRequest *request, uint8_t *data, size_t len, size_t index, size_t total) override;
  bool isRequestHandlerTrivial() const override { return false; }

  /// Bodies above this are refused with 413 before they are buffered. One
  /// RSA-2048 JWK is about 2.5 KB, so this stays just above it.
  static constexpr size_t MAX_BODY_SIZE = 4096;

  enum class Route : uint8_t { NONE, PROVISION, ACTIVATE, DEACTIVATE, WIPE, STATUS };

 protected:
  int handle_(AsyncWebServerRequest *request, Route route);
  void send_(AsyncWebServerRequest *request, const Result &result);
  void reset_body_();
  void log_stack_();

  NkpuServer *server_;

  // httpd runs one request at a time, so one body buffer is enough. It is
  // tied to the request it was collected for, and wiped after every request.
  std::vector<uint8_t> body_;
  const AsyncWebServerRequest *body_request_{nullptr};
  bool body_complete_{false};
  bool body_too_large_{false};
  bool body_out_of_order_{false};

  uint32_t stack_high_water_{UINT32_MAX};
  char retry_after_[12]{};
};

}  // namespace esphome::nkpu_server