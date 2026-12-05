#include "screen.h"
#include "common.h"
#include "screen_capture.h"

#include <sstream>

namespace mal {

std::string make_h264_init_event(const H264Config& cfg) {
    json j;
    j["type"] = "h264_init";
    j["codec"] = cfg.codec;
    j["width"] = cfg.width;
    j["height"] = cfg.height;
    j["fps"] = cfg.fps;
    j["avc_config"] = base64_encode(cfg.avc_config);
    return j.dump();
}

std::string make_h264_frame_event(bool keyframe, uint64_t timestamp_ms,
                                  const std::vector<uint8_t>& frame) {
    json j;
    j["type"] = "h264_frame";
    j["keyframe"] = keyframe;
    j["timestamp_ms"] = static_cast<double>(timestamp_ms);
    j["size"] = static_cast<int>(frame.size());
    return j.dump();
}

std::string make_screen_error_event(const std::string& message) {
    json j;
    j["type"] = "screen_error";
    j["msg"] = message.empty() ? "DXGI/H264 stream failed, falling back to GDI"
                               : message;
    return j.dump();
}

bool capture_encode_and_format(screen::H264Encoder& encoder, H264Config& cfg,
                               std::string& frame_event) {
    screen::RawFrame frame;
    if (!screen::capture_screen(frame)) {
        frame_event = make_screen_error_event("screen capture failed");
        return false;
    }
    if (cfg.width != frame.width || cfg.height != frame.height) {
        cfg.width = frame.width;
        cfg.height = frame.height;
        cfg.fps = 5;
        cfg.avc_config.clear();
        if (!encoder.init(frame.width, frame.height, cfg.fps)) {
            frame_event = make_screen_error_event("H264 encoder init failed");
            return false;
        }
        cfg.avc_config = encoder.extradata();
    }
    static int frame_number = 0;
    const bool keyframe = (frame_number++ % (cfg.fps * 2)) == 0;
    const std::vector<uint8_t> packet =
        encoder.encode(frame.rgba, frame.width, frame.height, keyframe);
    if (packet.empty()) {
        frame_event = make_screen_error_event("H264 encode failed");
        return false;
    }
    frame_event = make_h264_frame_event(keyframe, 0, packet);
    return true;
}

} // namespace mal
