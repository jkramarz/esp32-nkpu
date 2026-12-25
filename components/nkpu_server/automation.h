#pragma once

#include <string>

#include "esphome/core/automation.h"
#include "esphome/core/helpers.h"

#include "nkpu_server.h"

namespace esphome::nkpu_server {

// Triggers. The component fires them on the main loop, whichever task the
// event happened in.

class ActivateTrigger : public Trigger<bool> {
 public:
  explicit ActivateTrigger(NkpuServer *parent) {
    parent->add_on_activate_callback([this](bool success) { this->trigger(success); });
  }
};

class DeactivateTrigger : public Trigger<std::string> {
 public:
  explicit DeactivateTrigger(NkpuServer *parent) {
    parent->add_on_deactivate_callback([this](const std::string &reason) { this->trigger(reason); });
  }
};

class StateChangeTrigger : public Trigger<std::string> {
 public:
  explicit StateChangeTrigger(NkpuServer *parent) {
    parent->add_on_state_change_callback([this](const std::string &state) { this->trigger(state); });
  }
};

class UnlockTrigger : public Trigger<std::string, bool> {
 public:
  explicit UnlockTrigger(NkpuServer *parent) {
    parent->add_on_unlock_callback([this](const std::string &client, bool success) {
      this->trigger(client, success);
    });
  }
};

class AuthFailureTrigger : public Trigger<std::string> {
 public:
  explicit AuthFailureTrigger(NkpuServer *parent) {
    parent->add_on_auth_failure_callback([this](const std::string &path) { this->trigger(path); });
  }
};

class RejectedTrigger : public Trigger<std::string, std::string> {
 public:
  explicit RejectedTrigger(NkpuServer *parent) {
    parent->add_on_rejected_callback(
        [this](const std::string &client, const std::string &reason) { this->trigger(client, reason); });
  }
};

// Actions. They need no admin_token: whoever can run them already controls
// the device through the ESPHome API.

template<typename... Ts> class ActivateAction : public Action<Ts...>, public Parented<NkpuServer> {
 public:
  explicit ActivateAction(NkpuServer *parent) : Parented<NkpuServer>(parent) {}
  TEMPLATABLE_VALUE(std::string, password)

  void play(const Ts &...x) override {
    if (!this->password_.has_value()) {
      this->parent_->activate_in_background(nullptr);
      return;
    }
    std::string password = this->password_.value(x...);
    ScopedWipe<std::string> wipe_password{password};
    this->parent_->activate_in_background(&password);
  }
};

template<typename... Ts> class DeactivateAction : public Action<Ts...>, public Parented<NkpuServer> {
 public:
  explicit DeactivateAction(NkpuServer *parent) : Parented<NkpuServer>(parent) {}
  void play(const Ts &...x) override { this->parent_->deactivate(); }
};

template<typename... Ts> class WipeAction : public Action<Ts...>, public Parented<NkpuServer> {
 public:
  explicit WipeAction(NkpuServer *parent) : Parented<NkpuServer>(parent) {}
  void play(const Ts &...x) override { this->parent_->wipe(); }
};

// Conditions.

template<typename... Ts> class IsActiveCondition : public Condition<Ts...>, public Parented<NkpuServer> {
 public:
  explicit IsActiveCondition(NkpuServer *parent) : Parented<NkpuServer>(parent) {}
  bool check(const Ts &...x) override { return this->parent_->get_state() == State::ACTIVE; }
};

template<typename... Ts> class IsLockedCondition : public Condition<Ts...>, public Parented<NkpuServer> {
 public:
  explicit IsLockedCondition(NkpuServer *parent) : Parented<NkpuServer>(parent) {}
  bool check(const Ts &...x) override { return this->parent_->get_state() == State::LOCKED; }
};

/// Keys anywhere: pending, locked or active.
template<typename... Ts> class IsProvisionedCondition : public Condition<Ts...>, public Parented<NkpuServer> {
 public:
  explicit IsProvisionedCondition(NkpuServer *parent) : Parented<NkpuServer>(parent) {}
  bool check(const Ts &...x) override { return this->parent_->get_state() != State::UNPROVISIONED; }
};

}  // namespace esphome::nkpu_server