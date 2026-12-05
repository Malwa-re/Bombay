#include "common.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace mal {

std::string rolling_xor_decrypt(const std::string& input, uint8_t initial_key) {
    std::string out;
    out.reserve(input.size());
    uint8_t key = initial_key;
    for (size_t i = 0; i < input.size(); ++i) {
        out.push_back(static_cast<char>(static_cast<uint8_t>(input[i]) ^ key));
        key = static_cast<uint8_t>((key + i) & 0x7f);
    }
    return out;
}

std::string base64_encode(const std::vector<uint8_t>& data) {
    static const char* table =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < data.size(); i += 3) {
        const uint32_t v = (uint32_t(data[i]) << 16) |
                           ((i + 1 < data.size()) ? uint32_t(data[i + 1]) << 8 : 0) |
                           ((i + 2 < data.size()) ? uint32_t(data[i + 2]) : 0);
        out.push_back(table[(v >> 18) & 63]);
        out.push_back(table[(v >> 12) & 63]);
        out.push_back(i + 1 < data.size() ? table[(v >> 6) & 63] : '=');
        out.push_back(i + 2 < data.size() ? table[v & 63] : '=');
    }
    return out;
}

std::vector<uint8_t> base64_decode(const std::string& text) {
    std::vector<uint8_t> out;
    int value = 0, bits = -8;
    for (char c : text) {
        if (c == '=') break;
        const std::string alpha =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const size_t d = alpha.find(c);
        if (d == std::string::npos) continue;
        value = (value << 6) | static_cast<int>(d);
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<uint8_t>((value >> bits) & 0xff));
            bits -= 8;
        }
    }
    return out;
}

std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::string item;
    std::istringstream is(s);
    while (std::getline(is, item, sep)) out.push_back(item);
    return out;
}

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

void log_line(LogLevel level, const std::string& message) {
    std::cerr << '[' << (level == LogLevel::Error ? "ERROR" : "INFO") << "] "
              << message << '\n';
}

json json_parse(const std::string& text) {
    return json::parse(text);
}

} // namespace mal
