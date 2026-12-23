#pragma once
#include <mutex>
#include <optional>
#include <string>
#include <unordered_set>

namespace landrop {

class AuthManager {
public:
    AuthManager(bool enabled, const std::string& custom_pin = "");

    bool is_enabled() const { return enabled_; }
    const std::string& pin() const { return pin_; }
    const std::string& qr_token() const { return qr_token_; }

    std::optional<std::string> verify_pin_and_issue_token(const std::string& candidate_pin);
    bool verify_token(const std::string& token) const;

private:
    bool enabled_ = true;
    std::string pin_;
    std::string qr_token_;
    mutable std::mutex mu_;
    std::unordered_set<std::string> valid_tokens_;
};

} // namespace landrop
