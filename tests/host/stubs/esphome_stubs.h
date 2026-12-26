// The host test stubs for the headers the modules under test include:
// "esphome/core/log.h" and <ArduinoJson.h> resolve here, next to this file.

#pragma once

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <stdexcept>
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
};

struct Value {
  std::variant<std::monostate, bool, int, double, std::string> v;
  Object *obj{nullptr};  // set when the value is an object

  Value() = default;
  Value(const char *s) : v(std::string(s)) {}
  Value(std::string s) : v(std::move(s)) {}
  Value(int i) : v(i) {}
  Value(bool b) : v(b) {}
  Value(double d) : v(d) {}
  Value(std::monostate) : v(std::monostate{}) {}
  ~Value() { delete obj; }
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
    if (c == '{') {
      // parse_object() allocates its own members; wrap the object in a Value
      // so the caller only ever handles Values.
      Object *obj = parse_object();
      auto *v = new Value(std::monostate{});
      v->obj = obj;
      return v;
    }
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

  // The object is returned wrapped in a Value (see parse_value()); the
  // members are owned by the Value, which the caller deletes.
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

class JsonVariantConst {
 public:
  JsonVariantConst(JsonStub::Value *v) : v_(v) {}
  bool isNull() const { return v_ == nullptr; }
  template<typename T> bool is() const;
  template<typename T> T as() const;
  // Assignment, for the stub's JsonObject: k["n"] = value.
  JsonVariantConst &operator=(const char *s) {
    if (v_ != nullptr)
      v_->v = std::string(s);
    return *this;
  }
  JsonVariantConst &operator=(int i) {
    if (v_ != nullptr)
      v_->v = i;
    return *this;
  }
  JsonVariantConst &operator=(double d) {
    if (v_ != nullptr)
      v_->v = d;
    return *this;
  }
  JsonVariantConst &operator=(bool b) {
    if (v_ != nullptr)
      v_->v = b;
    return *this;
  }
  JsonVariantConst &operator=(std::string s) {
    if (v_ != nullptr)
      v_->v = std::move(s);
    return *this;
  }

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

template<typename T> T JsonVariantConst::as() const {
  if constexpr (std::is_same_v<T, const char *>) {
    static std::map<const JsonStub::Value *, std::string> cache;
    auto &s = cache[v_];
    s = std::get<std::string>(v_->v);
    return s.c_str();
  } else {
    if (std::holds_alternative<int>(v_->v))
      return static_cast<T>(std::get<int>(v_->v));
    return static_cast<T>(std::get<double>(v_->v));
  }
}

class JsonObjectConst {
 public:
  JsonObjectConst(JsonStub::Object *o = nullptr) : o_(o) {}
  bool isNull() const { return o_ == nullptr; }

  struct Member {
    const char *name;
    JsonStub::Value *value;
    // The component does JsonVariantConst v = k[name]; a Member converts to
    // a variant through its value.
    operator JsonVariantConst() const { return JsonVariantConst{value}; }
  };
  Member operator[](const char *name) const { return Member{name, find(name)}; }
  JsonStub::Value *find(const char *name) const { return o_ ? o_->find(name) : nullptr; }

 private:
  JsonStub::Object *o_;
};

// The writable form, for serialize_key(): k["n"] = value.
class JsonObject {
 public:
  JsonObject(JsonStub::Object *o = nullptr) : o_(o) {}
  bool isNull() const { return o_ == nullptr; }

  // Like ArduinoJson, writing through operator[] creates the member when it
  // does not exist yet; the variant binds to the (new) value's slot. A stub
  // that only looked members up made every assignment in serialize_key() a
  // silent no-op and hid the "null"-document bug from the round-trip test.
  JsonVariantConst operator[](const char *name) const {
    if (o_ == nullptr)
      return JsonVariantConst{nullptr};
    JsonStub::Value *&slot = o_->members[name];
    if (slot == nullptr)
      slot = new JsonStub::Value(std::monostate{});
    return JsonVariantConst{slot};
  }

 private:
  JsonStub::Object *o_;
};

// The component calls doc.as<JsonObjectConst>() and doc.as<JsonObject>(),
// and doc["..."] for reading. ArduinoJson's overloads are distinguished by
// their template argument; the stub dispatches on it with a helper at
// namespace scope, since a class cannot have explicit specialisations.
template<typename T> struct NkpuAsResult {
  using type = JsonObjectConst;
};
template<> struct NkpuAsResult<JsonObject> {
  using type = JsonObject;
};

// The document owns the parsed tree; the destructor deletes the members.
// The constructor takes the wiping allocator the component passes; the stub
// ignores it (the test never holds a private key in a document).
class JsonDocument {
 public:
  JsonDocument() = default;
  explicit JsonDocument(JsonStub::Object *) : owned_(new JsonStub::Object()) {}
  explicit JsonDocument(void *) : owned_(new JsonStub::Object()) {}
  ~JsonDocument() { clear_(); }

  bool deserialize(const char *json, size_t) {
    clear_();
    try {
      JsonStub::Parser parser(json);
      auto *v = parser.parse();
      if (v == nullptr || v->obj == nullptr) {
        delete v;
        return false;
      }
      owned_ = v->obj;
      v->obj = nullptr;  // the document owns it now
      delete v;
      return true;
    } catch (...) {
      return false;
    }
  }

  // ArduinoJson: is<JsonObject>() is true when the document holds an object.
  template<typename T> bool is() const {
    if constexpr (std::is_same_v<T, JsonObject> || std::is_same_v<T, JsonObjectConst>)
      return owned_ != nullptr;
    return false;
  }

  // The component calls doc.as<JsonObjectConst>() and doc.as<JsonObject>(),
  // and doc["..."] for reading. The return type is dispatched through
  // NkpuAsResult, above.
  template<typename T> typename NkpuAsResult<T>::type as() const {
    if constexpr (std::is_same_v<T, JsonObject>) {
      return JsonObject{owned_};
    } else {
      return JsonObjectConst{owned_};
    }
  }
  // ArduinoJson's converting form. The stub's document always owns an object
  // (the allocator constructor), so to<T>() behaves like as<T>() here.
  template<typename T> typename NkpuAsResult<T>::type to() const { return as<T>(); }
  template<typename T> JsonObjectConst operator[](const char *) const { return JsonObjectConst{owned_}; }
  template<typename T> JsonObject operator[](const char *) const { return JsonObject{owned_}; }

  // The flat member list, for the serializeJson() free function below:
  // strings quoted and minimally escaped, numbers and booleans verbatim.
  // The component's documents hold base64url text and small integers.
  void serialize_into(std::string &out) const {
    out += '{';
    bool first = true;
    if (owned_ != nullptr) {
      for (auto &[name, v] : owned_->members) {
        if (!first)
          out += ',';
        first = false;
        out += '"';
        append_escaped(out, name);
        out += "\":";
        if (std::holds_alternative<std::string>(v->v)) {
          out += '"';
          append_escaped(out, std::get<std::string>(v->v));
          out += '"';
        } else if (std::holds_alternative<int>(v->v)) {
          out += std::to_string(std::get<int>(v->v));
        } else if (std::holds_alternative<double>(v->v)) {
          out += std::to_string(std::get<double>(v->v));
        } else if (std::holds_alternative<bool>(v->v)) {
          out += std::get<bool>(v->v) ? "true" : "false";
        } else {
          out += "null";
        }
      }
    }
    out += '}';
  }

 private:
  static void append_escaped(std::string &out, const std::string &s) {
    for (char c : s) {
      if (c == '"' || c == '\\')
        out += '\\';
      else if (c == '\n')
        out += "\\n";
      else if (c == '\r')
        out += "\\r";
      else if (c == '\t')
        out += "\\t";
      else
        out += c;
    }
  }
  void clear_() {
    if (owned_ == nullptr)
      return;
    for (auto &[_, v] : owned_->members)
      delete v;
    delete owned_;
    owned_ = nullptr;
  }

  JsonStub::Object *owned_{nullptr};
};

// The serializeJson()/measureJson()/deserializeJson() the component uses for
// /status and serialize_key(). serializeJson() writes the real members --
// the serialize_key() round-trip test depends on it. measureJson() only
// feeds std::string::reserve(), so a constant is enough.
inline void serializeJson(JsonDocument &doc, std::string &out) { doc.serialize_into(out); }
inline size_t measureJson(JsonDocument &) { return 2; }
inline size_t serializeJson(JsonDocument &, const char *) { return 2; }
// ArduinoJson's deserializeJson() is truthy on error (it returns a
// DeserializationError), and the component's call sites test it that way;
// the stub's deserialize() is truthy on success, so invert here.
// ArduinoJson's deserializeJson() is truthy on error (it yields a
// DeserializationError), which is how the component tests it; the stub's
// deserialize() is truthy on success, so invert.
inline bool deserializeJson(JsonDocument &doc, const char *json, size_t len) {
  return !doc.deserialize(json, len);
}

// ArduinoJson's Allocator, for the component's WipingAllocator. The real
// ArduinoJson declares these as pure virtuals the component overrides; the
// stub gives them bodies so the component's definitions match.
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