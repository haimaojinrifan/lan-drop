#include "core/auth_manager.hpp"
#include "common/fs_utils.hpp"

#include <iomanip>
#include <random>
#include <sstream>

namespace landrop {

namespace {

std::string generate_six_digit_pin() {
    std::random_device rd;
    std::mt19937 rng(rd());
    std::uniform_int_distribution<int> dist(0, 999999);
    std::ostringstream oss;
    oss << std::setw(6) << std::setfill('0') << dist(rng);
    return oss.str();
}

std::string generate_short_base62(std::size_t len) {
    static constexpr char kAlphabet[] =
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    std::random_device rd;
    std::mt19937 rng(rd());
    std::uniform_int_distribution<std::size_t> dist(0, sizeof(kAlphabet) - 2);
    std::string out;
    out.reserve(len);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(kAlphabet[dist(rng)]);
    }
    return out;
}

} // namespace

AuthManager::AuthManager(bool enabled, const std::string& custom_pin)
    : enabled_(enabled) {
    if (!enabled_) {
        return;
    }
    pin_ = custom_pin.empty() ? generate_six_digit_pin() : custom_pin;
    qr_token_ = generate_short_base62(5);
    valid_tokens_.insert(qr_token_);
}

std::optional<std::string> AuthManager::verify_pin_and_issue_token(const std::string& candidate_pin) {
    if (!enabled_) {
        return std::string("disabled");
    }
    if (candidate_pin != pin_) {
        return std::nullopt;
    }
    std::string token = random_hex(24);
    std::lock_guard<std::mutex> lock(mu_);
    valid_tokens_.insert(token);
    return token;
}

bool AuthManager::verify_token(const std::string& token) const {
    if (!enabled_) {
        return true;
    }
    if (token.empty()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    return valid_tokens_.find(token) != valid_tokens_.end();
}

} // namespace landrop
