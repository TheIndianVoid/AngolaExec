// log.cpp — the trace sink.
//
// boot.log: relative path, exactly like the proven reference — the
// file lands in the process working directory, appended per line.
// ODS mirrors the same text for a live debugger. kTrace=false makes
// every path a no-op (ship state).

#include "log.h"

#include <windows.h>
#include <cstring>

namespace fem {

void
say(const char *text)
{
    HANDLE h = CreateFileW(L"boot.log", FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, text, static_cast<DWORD>(std::strlen(text)), &w, nullptr);
        WriteFile(h, "\r\n", 2, &w, nullptr);
        CloseHandle(h);
    }
    OutputDebugStringA("[femexec] ");
    OutputDebugStringA(text);
    OutputDebugStringA("\n");
}

} // namespace fem
