#include "http_handler.h"

#include <cinttypes>
#include <cstdio>
#include <cstring>

#include <esp_http_server.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include "esphome/core/log.h"
#include "esphome/core/string_ref.h"

#include "nkpu_server.h"

namespace esphome::nkpu_server {

static const char *const TAG = "nkpu_server.http";

namespace {

using Route = HttpHandler::Route;

/// Matches the component's paths. Unlike esp32-tang, nothing is looked up by
/// path segment: every endpoint is a fixed name.
Route match(StringRef url) {
  if (url == "/provision")
    return Route::PROVISION;
  if (url == "/activate")
    return Route::ACTIVATE;
  if (url == "/deactivate")
    return Route::DEACTIVATE;
  if (url == "/wipe")
    return Route::WIPE;
  if (url == "/status")
    return Route::STATUS;
  return Route::NONE;
}

const char *status_line(int code) {
  // httpd_resp_set_status() needs the full line, and the request's own
  // send() turns most codes into 500.
  switch (code) {
    case 200:
      return "200 OK";
    case 400:
      return "400 Bad Request";
    case 401:
      return "401 Unauthorized";
    case 404:
      return "404 Not Found";
    case 405:
      return "405 Method Not Allowed";
    case 409:
      return "409 Conflict";
    case 413:
      return "413 Content Too Large";
    case 415:
      return "415 Unsupported Media Type";
    case 429:
      return "429 Too Many Requests";
    default:
      return "500 Internal Server Error";
  }
}

const char *method_name(http_method method) {
  return method == HTTP_GET ? "GET" : method == HTTP_POST ? "POST" : http_method_str(method);
}

}  // namespace

bool HttpHandler::canHandle(AsyncWebServerRequest *request) const {
  char url_buf[AsyncWebServerRequest::URL_BUF_SIZE];
  return match(request->url_to(url_buf)) != Route::NONE;
}

void HttpHandler::handleBody(AsyncWebServerRequest *request, uint8_t *data, size_t len, size_t index, size_t total) {
  if (index == 0) {
    this->reset_body_();
    this->body_request_ = request;
    if (total > MAX_BODY_SIZE) {
      this->body_too_large_ = true;
    } else {
      // Reserved once, so the buffer never reallocates and leaves an unwiped
      // copy behind. The body may hold the private exponent.
      this->body_.reserve(total);
    }
  }
  if (request != this->body_request_ || this->body_too_large_ || this->body_out_of_order_)
    return;
  if (index != this->body_.size() || this->body_.size() + len > total) {
    this->body_out_of_order_ = true;
    return;
  }
  this->body_.insert(this->body_.end(), data, data + len);
  this->body_complete_ = this->body_.size() == total;
}

void HttpHandler::handleRequest(AsyncWebServerRequest *request) {
  char url_buf[AsyncWebServerRequest::URL_BUF_SIZE];
  Route route = match(request->url_to(url_buf));
  const char *method = method_name(request->method());
  this->handle_(request, route);
  this->reset_body_();
}

int HttpHandler::handle_(AsyncWebServerRequest *request, Route route) {
  char url_buf[AsyncWebServerRequest::URL_BUF_SIZE];
  StringRef url = request->url_to(url_buf);
  std::string path(url.c_str(), url.size());
  const char *method = method_name(request->method());

  Result result = Result::text(404, "Not found");
  if (route == Route::NONE) {
    this->send_(request, result);
    return result.status;
  }

  bool is_post = route != Route::STATUS;
  if (method != (is_post ? HTTP_POST : HTTP_GET)) {
    httpd_resp_set_hdr(*request, "Allow", is_post ? "POST" : "GET");
    result = Result::text(405, "Method not allowed");
    this->send_(request, result);
    return result.status;
  }

  if (is_post) {
    // web_server_base hands only non-form bodies to handleBody(). Form data
    // (curl -d, or no Content-Type) goes to its own parser and never arrives.
    bool collected = this->body_request_ == request;
    size_t content_length = request->contentLength();
    if (!collected)
      this->reset_body_();

    const char *body_error = nullptr;
    if (collected && this->body_too_large_) {
      result = Result::text(413, "Body too large");
      body_error = "too large";
    } else if (content_length > 0 && !collected) {
      result = Result::text(415, "Send the body as JSON (Content-Type: application/json)");
      body_error = "not JSON";
    } else if (collected &&
               (this->body_out_of_order_ || !this->body_complete_ || this->body_.size() != content_length)) {
      result = Result::text(400, "Incomplete body");
      body_error = "incomplete";
    }
    if (body_error != nullptr) {
      this->send_(request, result);
      ESP_LOGW(TAG, "%s %s -> %d: body %s", method, path.c_str(), result.status, body_error);
      return result.status;
    }
  }

  bool management = route == Route::PROVISION || route == Route::ACTIVATE || route == Route::DEACTIVATE ||
                    route == Route::WIPE;
  auto authorization = request->get_header("Authorization");
  bool checks_token =
      this->server_->has_admin_token() && (management || (route == Route::STATUS && authorization.has_value()));
  bool checks_password = route == Route::ACTIVATE && this->server_->get_require_password();
  uint32_t blocked_ms = 0;
  bool token_ok = true;

  if (route == Route::ACTIVATE && this->server_->get_key_storage() == KeyStorage::RAM) {
    // Nothing is stored with ram, so there is nothing to activate.
    result = Result::text(404, "Not found: /activate needs key_storage: nvs");
  } else if ((checks_token || checks_password) &&
             (blocked_ms = this->server_->auth_blocked_ms(checks_token, checks_password)) != 0) {
    snprintf(this->retry_after_, sizeof(this->retry_after_), "%" PRIu32, (blocked_ms + 999) / 1000);
    httpd_resp_set_hdr(*request, "Retry-After", this->retry_after_);
    result = Result::text(429, "Too many failed attempts. Retry later.");
    ESP_LOGW(TAG, "%s %s: refused by auth backoff for %s s", method, path.c_str(), this->retry_after_);
  } else if (checks_token && !(token_ok = this->server_->check_token(authorization))) {
    this->server_->auth_result(Secret::TOKEN, false);
    httpd_resp_set_hdr(*request, "WWW-Authenticate", "Bearer");
    result = Result::text(401, "Unauthorized");
    ESP_LOGW(TAG, "%s %s: missing or wrong token", method, path.c_str());
  } else {
    if (checks_token)
      this->server_->auth_result(Secret::TOKEN, true);
    switch (route) {
      case Route::PROVISION:
        result = this->server_->provision(this->body_);
        break;
      case Route::ACTIVATE:
        result = this->server_->activate(this->body_);
        break;
      case Route::DEACTIVATE:
        result = this->server_->deactivate();
        break;
      case Route::WIPE:
        result = this->server_->wipe();
        break;
      case Route::STATUS:
        result = this->server_->status(!this->server_->has_admin_token() || (checks_token && token_ok));
        break;
      default:
        break;
    }
    this->log_stack_();
  }

  this->send_(request, result);
  return result.status;
}

void HttpHandler::send_(AsyncWebServerRequest *request, const Result &result) {
  httpd_req_t *req = *request;
  httpd_resp_set_status(req, status_line(result.status));
  httpd_resp_set_type(req, result.content_type);
  httpd_resp_send(req, result.body.data(), result.body.size());
}

void HttpHandler::reset_body_() {
  wipe(this->body_);
  std::vector<uint8_t>().swap(this->body_);
  this->body_request_ = nullptr;
  this->body_complete_ = false;
  this->body_too_large_ = false;
  this->body_out_of_order_ = false;
}

void HttpHandler::log_stack_() {
  uint32_t free_bytes = uxTaskGetStackHighWaterMark(nullptr);
  if (free_bytes < this->stack_high_water_) {
    this->stack_high_water_ = free_bytes;
    ESP_LOGI(TAG, "httpd stack: %" PRIu32 " bytes never used", free_bytes);
  }
}

}  // namespace esphome::nkpu_server