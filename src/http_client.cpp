#ifndef _WIN32
#include "http_client.h"

#include <curl/curl.h>

#include <sstream>

namespace mal::net {

namespace {
size_t write_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* out = static_cast<std::string*>(userdata);
    out->append(ptr, size * nmemb);
    return size * nmemb;
}

struct CurlCleanup {
    CURL* h;
    ~CurlCleanup() { if (h) curl_easy_cleanup(h); }
};

HttpResponse perform(CURL* curl) {
    HttpResponse r;
    const CURLcode rc = curl_easy_perform(curl);
    if (rc != CURLE_OK) {
        r.error = curl_easy_strerror(rc);
        return r;
    }
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &r.status);
    return r;
}

std::string header_lines(const std::map<std::string, std::string>& headers) {
    std::string out;
    for (const auto& kv : headers) out += kv.first + ": " + kv.second + "\r\n";
    return out;
}
} // namespace

bool websocket_probe(const std::string&) { return false; }

std::string url_encode(const std::string& s) {
    CURL* c = curl_easy_init();
    if (!c) return s;
    char* out = curl_easy_escape(c, s.c_str(), static_cast<int>(s.size()));
    std::string result = out ? out : s;
    if (out) curl_free(out);
    curl_easy_cleanup(c);
    return result;
}

std::string json_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

HttpResponse http_get(const std::string& url,
                      const std::map<std::string, std::string>& headers) {
    CURL* curl = curl_easy_init();
    if (!curl) { HttpResponse r; r.error = "curl init failed"; return r; }
    CurlCleanup cleanup{curl};
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    HttpResponse r;
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &r.body);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "TesBot/1.0");
    const std::string hdrs = header_lines(headers);
    struct curl_slist* list = nullptr;
    for (const auto& kv : headers)
        list = curl_slist_append(list, (kv.first + ": " + kv.second).c_str());
    if (list) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, list);
    r = perform(curl);
    if (list) curl_slist_free_all(list);
    (void)hdrs;
    return r;
}

HttpResponse http_post_bytes(const std::string& url,
                             const std::vector<uint8_t>& body,
                             const std::string& content_type,
                             const std::map<std::string, std::string>& headers) {
    CURL* curl = curl_easy_init();
    if (!curl) { HttpResponse r; r.error = "curl init failed"; return r; }
    CurlCleanup cleanup{curl};
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.data());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    HttpResponse r;
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &r.body);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    struct curl_slist* list = nullptr;
    list = curl_slist_append(list, ("Content-Type: " + content_type).c_str());
    for (const auto& kv : headers)
        list = curl_slist_append(list, (kv.first + ": " + kv.second).c_str());
    if (list) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, list);
    r = perform(curl);
    if (list) curl_slist_free_all(list);
    return r;
}

HttpResponse http_upload(const std::string& url,
                         const std::map<std::string, std::string>& fields,
                         const std::vector<std::pair<std::string, std::vector<uint8_t>>>& files) {
    CURL* curl = curl_easy_init();
    if (!curl) { HttpResponse r; r.error = "curl init failed"; return r; }
    CurlCleanup cleanup{curl};

    curl_mime* mime = curl_mime_init(curl);
    for (const auto& kv : fields) {
        curl_mimepart* part = curl_mime_addpart(mime);
        curl_mime_name(part, kv.first.c_str());
        curl_mime_data(part, kv.second.c_str(), CURL_ZERO_TERMINATED);
    }
    for (const auto& file : files) {
        curl_mimepart* part = curl_mime_addpart(mime);
        curl_mime_name(part, "file");
        curl_mime_filename(part, file.first.c_str());
        curl_mime_data(part, reinterpret_cast<const char*>(file.second.data()),
                       file.second.size());
    }
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_MIMEPOST, mime);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    HttpResponse r;
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &r.body);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L);
    r = perform(curl);
    curl_mime_free(mime);
    return r;
}

} // namespace mal::net
#endif // !_WIN32
