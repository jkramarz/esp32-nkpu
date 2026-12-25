// The host test stubs for the headers the modules under test include:
// "esphome/core/log.h" and <ArduinoJson.h> resolve here, next to this file.

#pragma once

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <variant>
#include <vector>

// --- ESPHome logging ---

#define ESP_LOGE(tag, ...)                                                                                              \
  do {                                                                                                                 \
    std::fprintf(stderr, "E %s: ", tag);                                                                                \
    std::fprintf(stderr, __VA_ARGS__);                                                                                 \
    std::fprintf(stderr, "\n");                                                                                        \
  } while (0)
#define ESP_LOGW(tag, ...)                                                                                              \
  do {                                                                                                                 \
    std::fprintf(stderr, "W %s: ", tag);                                                                                \
    std::fprintf(stderr, __VA_ARGS__);                                                                                 \
    std::fprintf(stderr, "\n");                                                                                        \
  } while (0)
#define ESP_LOGI(tag, ...)                                                                                              \
  do {                                                                                                                 \
    std::fprintf(stderr, "I %s: ", tag);                                                                                \
    std::fprintf(stderr, __VA_ARGS__);                                                                                 \
    std::fprintf(stderr, "\n");                                                                                        \
  } while (0)
#define ESP_LOGD(tag, ...) ((void) 0)
#define ESP_LOGCONFIG(tag, ...)                                                                                        \
  do {                                                                                                                 \
    std::fprintf(stderr, "C %s: ", tag);                                                                                \
    std::fprintf(stderr, __VA_ARGS__);                                                                                 \
    std::fprintf(stderr, "\n");                                                                                        \
  } while (0)

// --- ESP-IDF ---

// The heap size query the WipingAllocator uses for deallocate().
inline size_t heap_caps_get_allocated_size(const void *) { return 0; }

// --- A tiny JSON DOM, enough for the test payloads ---

namespace JsonStub {

struct Value;

struct Object {
  std::map<std::string, Value *> members;

  Value *find(const std::string &name) {
    auto it = members.find(name);
    return it == members.end() ? nullptr : it->second;
  }
  ~Object() {
    for (auto &[_, v] : members)
      delete v;
  }
};

struct Value {
  std::variant<std::monostate, bool, int, double, std::string> v;

  Value() = default;
  Value(std::string s) : v(std::move(s)) {}
  Value(int i) : v(i) {}
  Value(bool b) : v(b) {}
  Value(std::monostate) : v(std::monostate{}) {}
};

// A recursive-descent JSON parser: objects, strings, integers, floats,
// true/false/null. Enough for the test payloads; not a general parser.
class Parser {
 public:
  explicit Parser(const char *s) : s_(s) {}

  Value *parse() {
    skip_ws();
    return parse_value();
  }

 private:
  const char *s_;

  void skip_ws() {
    while (*s_ == ' ' || *s_ == '\t' || *s_ == '\n' || *s_ == '\r')
      s_++;
  }
  char peek() { return *s_; }
  char next() { return *s_++; }
  void expect(char c) {
    if (next() != c)
      throw std::runtime_error("unexpected character");
  }

  std::string parse_string() {
    expect('"');
    std::string out;
    for (;;) {
      char c = next();
      if (c == '"')
        break;
      if (c == '\\') {
        c = next();
        switch (c) {
          case '"': out += '"'; break;
          case '\\': out += '\\'; break;
          case '/': out += '/'; break;
          case 'n': out += '\n'; break;
          case 'r': out += '\r'; break;
          case 't': out += '\t'; break;
          case 'b': out += '\b'; break;
          case 'f': out += '\f'; break;
          case 'u':
            for (int i = 0; i < 4; i++)
              next();
            break;
          default: throw std::runtime_error("bad escape");
        }
      } else {
        out += c;
      }
    }
    return out;
  }

  Value *parse_value() {
    skip_ws();
    char c = peek();
    if (c == '{')
      return parse_object();
    if (c == '"')
      return new Value(parse_string());
    if (c == 't' || c == 'f' || c == 'n')
      return parse_literal();
    return parse_number();
  }

  Value *parse_literal() {
    std::string word;
    while (peek() && !isspace(peek()))
      word += next();
    if (word == "true")
      return new Value(true);
    if (word == "false")
      return new Value(false);
    return new Value(std::monostate{});
  }

  Value *parse_number() {
    std::string num;
    bool dot = false;
    while (peek() && (isdigit(peek()) || peek() == '-' || peek() == '+' || peek() == 'e' || peek() == 'E')) {
      if (peek() == '.')
        dot = true;
      num += next();
    }
    if (dot)
      return new Value(std::stod(num));
    return new Value(std::stoi(num));
  }

  Object *parse_object() {
    expect('{');
    auto obj = new Object();
    skip_ws();
    if (peek() == '}') {
      next();
      return obj;
    }
    for (;;) {
      skip_ws();
      std::string name = parse_string();
      skip_ws();
      expect(':');
      obj->members[name] = parse_value();
      skip_ws();
      char c = next();
      if (c == '}')
        break;
      if (c != ',')
        throw std::runtime_error("bad object");
    }
    return obj;
  }
};

}  // namespace JsonStub

// --- The ArduinoJson surface the component uses ---

class JsonObjectConst {
 public:
  JsonObjectConst(JsonStub::Object *o) : o_(o) {}
  bool isNull() const { return o_ == nullptr; }

  struct Member {
    const char *name;
    JsonStub::Value *value;
  };
  Member operator[](const char *name) const { return Member{name, find(name)}; }
  JsonStub::Value *find(const char *name) const { return o_ ? o_->find(name) : nullptr; }
};

class JsonVariantConst {
 public:
  explicit JsonVariantConst(JsonStub::Value *v) : v_(v) {}
  bool isNull() const { return v_ == nullptr; }
  template<typename T> bool is() const;
  const char *as<const char *>() const;
  double as<double>() const;

 private:
  JsonStub::Value *v_;
};

template<typename T> bool JsonVariantConst::is() const {
  if (v_ == nullptr)
    return false;
  if constexpr (std::is_same_v<T, const char *>)
    return std::holds_alternative<std::string>(v_->v);
  if constexpr (std::is_same_v<T, int>)
    return std::holds_alternative<int>(v_->v);
  if constexpr (std::is_same_v<T, double>)
    return std::holds_alternative<double>(v_->v);
  return false;
}

inline const char *JsonVariantConst::as<const char *>() const {
  static std::map<const JsonStub::Value *, std::string> cache;
  auto &s = cache[v_];
  s = std::get<std::string>(v_->v);
  return s.c_str();
}

inline double JsonVariantConst::as<double>() const {
  if (std::holds_alternative<int>(v_->v))
    return std::get<int>(v_->v);
  return std::get<double>(v_->v);
}

class JsonDocument {
 public:
  JsonDocument() = default;
  explicit JsonDocument(JsonStub::Object *) : owned_(new JsonStub::Object()) {}
  ~JsonDocument() { delete owned_; }

  bool deserialize(const char *json, size_t) {
    try {
      JsonStub::Parser parser(json);
      auto *v = parser.parse();
      if (auto *obj = dynamic_cast<JsonStub::Object *>(v)) {
        owned_ = obj;
        return true;
      }
      delete v;
      return false;
    } catch (...) {
      return false;
    }
  }

  template<typename T> bool is() const { return std::is_same_v<T, JsonStub::Object> && owned_ != nullptr; }

  JsonObjectConst as<JsonObjectConst>() const { return JsonObjectConst{owned_}; }
  JsonObjectConst operator[](const char *) const { return JsonObjectConst{owned_}; }

 private:
  JsonStub::Object *owned_{nullptr};
};

// The serializeJson()/measureJson() the component uses for /status and
// serialize_key(): the test does not exercise them; stubs that produce a
// marker string are enough to compile.
inline void serializeJson(JsonDocument &, std::string &out) { out = "{}"; }
inline size_t measureJson(JsonDocument &) { return 2; }
inline size_t serializeJson(JsonDocument &, const char *) { return 2; }

// ArduinoJson's Allocator, for the component's WipingAllocator.
class Allocator {
 public:
  virtual ~Allocator() = default;
  virtual void *allocate(size_t size) = 0;
  virtual void deallocate(void *ptr) = 0;
  virtual void *reallocate(void *ptr, size_t new_size) = 0;
};

namespace ArduinoJson {
using Allocator = ::Allocator;
}