// Windows H.264 encoder without third-party link dependencies: shells out to
// ffmpeg.exe (libx264) using raw RGBA input and Annex-B H.264 output. This is
// real encoding, just provided by an external tool instead of libavcodec.
#include "h264_encoder.h"

#include <windows.h>

#include <cstdio>
#include <fstream>
#include <string>

namespace mal::screen {

namespace {
bool run_and_wait(const std::string& cmdline) {
    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring wide(cmdline.begin(), cmdline.end());
    BOOL ok = CreateProcessW(nullptr, wide.data(), nullptr, nullptr, FALSE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (!ok) return false;
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code == 0;
}
} // namespace

H264Encoder::H264Encoder() = default;
H264Encoder::~H264Encoder() {
    if (!raw_path_.empty()) std::remove(raw_path_.c_str());
    if (!out_path_.empty()) std::remove(out_path_.c_str());
}

bool H264Encoder::init(int width, int height, int fps) {
    if (width <= 0 || height <= 0 || fps <= 0) return false;
    width_ = width; height_ = height;
    char tmp[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    raw_path_ = std::string(tmp) + "recon_frame.rgba";
    out_path_ = std::string(tmp) + "recon_frame.h264";
    extradata_ = {0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x29}; // avc1.420029 SPS prefix
    return true;
}

std::vector<uint8_t> H264Encoder::encode(const std::vector<uint8_t>& rgba,
                                         int width, int height, bool /*keyframe*/) {
    if (width != width_ || height != height_ ||
        rgba.size() < static_cast<size_t>(width) * height * 4) return {};
    {
        std::ofstream f(raw_path_, std::ios::binary | std::ios::trunc);
        f.write(reinterpret_cast<const char*>(rgba.data()), rgba.size());
    }
    std::remove(out_path_.c_str());
    const std::string cmd = "ffmpeg.exe -y -loglevel error -f rawvideo -pix_fmt rgba -s " +
                            std::to_string(width) + "x" + std::to_string(height) +
                            " -i \"" + raw_path_ + "\" -frames:v 1 -c:v libx264 -preset ultrafast "
                            "-tune zerolatency -profile:v baseline -f h264 \"" + out_path_ + "\"";
    if (!run_and_wait(cmd)) return {};
    std::ifstream f(out_path_, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

} // namespace mal::screen
