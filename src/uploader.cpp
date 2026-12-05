#include "uploader.h"
#include "common.h"
#include "http_client.h"

#include <map>
#include <sstream>
#include <utility>

namespace mal {

Uploader::Uploader(std::string backend) : backend_(std::move(backend)) {}

std::string Uploader::endpoint() const {
    if (!backend_.empty() && backend_.back() == '/') return backend_ + "upload";
    return backend_ + "/upload";
}

bool Uploader::upload(const std::vector<CredRec>& records) {
    if (records.empty()) return true;

    std::map<std::string, std::string> fields;
    fields["count"] = std::to_string(records.size());
    fields["computer"] = "reconstruction";

    std::vector<std::pair<std::string, std::vector<uint8_t>>> files;
    for (size_t i = 0; i < records.size(); ++i) {
        std::ostringstream name;
        name << "record_" << i << "_" << records[i].type;
        files.emplace_back(name.str(), serialize_credential(records[i]));
    }
    const net::HttpResponse r = net::http_upload(endpoint(), fields, files);
    if (!r.ok()) {
        log_line(LogLevel::Error, "Upload failed: " + (r.error.empty()
                                                          ? std::to_string(r.status)
                                                          : r.error));
        return false;
    }
    return true;
}

} // namespace mal
