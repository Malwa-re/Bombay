#ifndef _WIN32
#include "h264_encoder.h"

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/imgutils.h>
#include <libavutil/opt.h>
#include <libswscale/swscale.h>
}

#include <algorithm>
#include <cstring>

namespace mal::screen {

H264Encoder::H264Encoder() = default;

H264Encoder::~H264Encoder() {
    if (frame_) av_frame_free(&frame_);
    if (sws_) sws_freeContext(sws_);
    if (ctx_) avcodec_free_context(&ctx_);
}

bool H264Encoder::init(int width, int height, int fps) {
    const AVCodec* codec = avcodec_find_encoder(AV_CODEC_ID_H264);
    if (!codec || width <= 0 || height <= 0 || fps <= 0) return false;
    ctx_ = avcodec_alloc_context3(codec);
    if (!ctx_) return false;

    ctx_->width = width;
    ctx_->height = height;
    ctx_->time_base = AVRational{1, fps};
    ctx_->framerate = AVRational{fps, 1};
    ctx_->pix_fmt = AV_PIX_FMT_YUV420P;
    ctx_->gop_size = fps * 2;
    ctx_->max_b_frames = 0;
    ctx_->bit_rate = static_cast<int64_t>(static_cast<double>(width) * height * fps * 0.15);
    av_opt_set(ctx_->priv_data, "preset", "ultrafast", 0);
    av_opt_set(ctx_->priv_data, "tune", "zerolatency", 0);
    // Baseline profile matches "avc1.420029" in the sample.
    av_opt_set(ctx_->priv_data, "profile", "baseline", 0);

    if (avcodec_open2(ctx_, codec, nullptr) < 0) {
        avcodec_free_context(&ctx_);
        return false;
    }
    if (ctx_->extradata_size > 0)
        extradata_.assign(ctx_->extradata, ctx_->extradata + ctx_->extradata_size);

    frame_ = av_frame_alloc();
    if (!frame_) return false;
    frame_->format = AV_PIX_FMT_YUV420P;
    frame_->width = width;
    frame_->height = height;
    if (av_frame_get_buffer(frame_, 32) < 0) return false;

    sws_ = sws_getContext(width, height, AV_PIX_FMT_RGBA,
                          width, height, AV_PIX_FMT_YUV420P,
                          SWS_BILINEAR, nullptr, nullptr, nullptr);
    width_ = width;
    height_ = height;
    return sws_ != nullptr;
}

std::vector<uint8_t> H264Encoder::encode(const std::vector<uint8_t>& rgba,
                                         int width, int height, bool keyframe) {
    std::vector<uint8_t> out;
    if (!ctx_ || !frame_ || !sws_ || rgba.size() < static_cast<size_t>(width) * height * 4)
        return out;
    if (width != width_ || height != height_) return out;
    if (av_frame_make_writable(frame_) < 0) return out;

    const uint8_t* src[4] = {rgba.data(), nullptr, nullptr, nullptr};
    int src_stride[4] = {width * 4, 0, 0, 0};
    sws_scale(sws_, src, src_stride, 0, height, frame_->data, frame_->linesize);
    frame_->pts = pts_++;
    if (keyframe) frame_->pict_type = AV_PICTURE_TYPE_I;
    else frame_->pict_type = AV_PICTURE_TYPE_NONE;

    if (avcodec_send_frame(ctx_, frame_) < 0) return out;
    AVPacket* packet = av_packet_alloc();
    if (!packet) return out;
    while (avcodec_receive_packet(ctx_, packet) == 0) {
        out.insert(out.end(), packet->data, packet->data + packet->size);
        av_packet_unref(packet);
    }
    av_packet_free(&packet);
    return out;
}

} // namespace mal::screen
#endif // !_WIN32
