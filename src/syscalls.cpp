#include "syscalls.h"
#include "common.h"

#include <map>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <cstdarg>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace mal {

namespace {
std::map<std::string, void*> g_functions;
std::map<std::string, uint16_t> g_ids;
bool g_available = false;

#ifdef _WIN32
const char* kNtdllFunctions[] = {
    "NtQuerySystemInformation", "NtQueryInformationProcess", "NtCreateFile",
    "NtReadFile", "NtWriteFile", "NtOpenProcess", "NtAllocateVirtualMemory",
    "NtProtectVirtualMemory", "NtCreateThreadEx", "NtGetContextThread",
    "NtSetContextThread", "NtTerminateProcess", "NtQueryVirtualMemory", "NtClose",
};
#endif
} // namespace

bool init_syscalls() {
    g_functions.clear();
    g_ids.clear();
    g_available = false;
#ifdef _WIN32
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        log_line(LogLevel::Error,
                 "Failed to initialize syscalls - falling back to standard APIs");
        return false;
    }
    for (const char* name : kNtdllFunctions) {
        void* fn = reinterpret_cast<void*>(GetProcAddress(ntdll, name));
        if (!fn) continue;
        g_functions[name] = fn;
        // x64 syscall stub: mov r10,rcx; mov eax,<id>; ...
        const auto* bytes = static_cast<const uint8_t*>(fn);
        if (bytes[0] == 0x4c && bytes[1] == 0x8b && bytes[2] == 0xd1 &&
            bytes[3] == 0xb8) {
            g_ids[name] = static_cast<uint16_t>(bytes[4] | (bytes[5] << 8));
        }
    }
    g_available = !g_functions.empty();
#else
    g_available = true;
#endif
    if (!g_available)
        log_line(LogLevel::Error,
                 "Failed to initialize syscalls - falling back to standard APIs");
    return g_available;
}

bool syscalls_available() { return g_available; }

void* resolve_syscall(const std::string& name) {
    const auto it = g_functions.find(name);
    return it == g_functions.end() ? nullptr : it->second;
}

uint16_t syscall_id(const std::string& name) {
    const auto it = g_ids.find(name);
    return it == g_ids.end() ? 0xffff : it->second;
}

long native_syscall(long number, ...) {
#ifndef _WIN32
    va_list ap;
    va_start(ap, number);
    long a1 = va_arg(ap, long), a2 = va_arg(ap, long), a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long), a5 = va_arg(ap, long), a6 = va_arg(ap, long);
    va_end(ap);
    return ::syscall(number, a1, a2, a3, a4, a5, a6);
#else
    (void)number;
    return 0;
#endif
}

} // namespace mal
