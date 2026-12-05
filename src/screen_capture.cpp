#include "screen_capture.h"

#include <algorithm>

#ifdef _WIN32
#include <windows.h>
#else
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#endif

namespace mal::screen {

#ifdef _WIN32
bool capture_screen(RawFrame& frame) {
    HDC dc = GetDC(nullptr);
    if (!dc) return false;
    HDC mem = CreateCompatibleDC(dc);
    const int w = GetDeviceCaps(dc, HORZRES);
    const int h = GetDeviceCaps(dc, VERTRES);
    HBITMAP bmp = CreateCompatibleBitmap(dc, w, h);
    HGDIOBJ old = SelectObject(mem, bmp);
    BitBlt(mem, 0, 0, w, h, dc, 0, 0, SRCCOPY);

    BITMAPINFO bi{};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;  // top-down
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    frame.rgba.resize(static_cast<size_t>(w) * h * 4);
    const int lines = GetDIBits(dc, bmp, 0, h, frame.rgba.data(), &bi, DIB_RGB_COLORS);

    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    ReleaseDC(nullptr, dc);
    if (lines != h) return false;
    // DIBs are BGRA; convert to RGBA for the encoder.
    for (size_t i = 0; i < frame.rgba.size(); i += 4)
        std::swap(frame.rgba[i], frame.rgba[i + 2]);
    frame.width = w;
    frame.height = h;
    return true;
}
#else
bool capture_screen(RawFrame& frame) {
    Display* display = XOpenDisplay(nullptr);
    if (!display) return false;
    Window root = DefaultRootWindow(display);
    XWindowAttributes attr{};
    if (!XGetWindowAttributes(display, root, &attr)) {
        XCloseDisplay(display);
        return false;
    }
    XImage* image = XGetImage(display, root, 0, 0, attr.width, attr.height,
                              AllPlanes, ZPixmap);
    XCloseDisplay(display);
    if (!image) return false;

    frame.width = attr.width;
    frame.height = attr.height;
    frame.rgba.resize(static_cast<size_t>(attr.width) * attr.height * 4);
    for (int y = 0; y < attr.height; ++y) {
        for (int x = 0; x < attr.width; ++x) {
            const unsigned long pixel = XGetPixel(image, x, y);
            const size_t dst = (static_cast<size_t>(y) * attr.width + x) * 4;
            frame.rgba[dst] = static_cast<uint8_t>((pixel >> 16) & 0xff);
            frame.rgba[dst + 1] = static_cast<uint8_t>((pixel >> 8) & 0xff);
            frame.rgba[dst + 2] = static_cast<uint8_t>(pixel & 0xff);
            frame.rgba[dst + 3] = 255;
        }
    }
    XDestroyImage(image);
    return true;
}
#endif

} // namespace mal::screen
