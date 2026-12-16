#include "Logger.hpp"

#include "../Common/Paths.hpp"

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <mutex>

namespace Logging
{
    namespace
    {
        constexpr int kMaxStackFrames = 32;

        std::mutex g_writeMutex;
        HANDLE g_file = INVALID_HANDLE_VALUE;
        std::atomic<Level> g_minimumLevel{ Level::Trace };
        std::atomic<bool> g_initialized{ false };
        PVOID g_vectoredHandler = nullptr;
        LPTOP_LEVEL_EXCEPTION_FILTER g_previousFilter = nullptr;

        std::uintptr_t g_moduleBase = 0;
        std::uintptr_t g_moduleEnd = 0;

        const char* LevelName(Level level)
        {
            switch (level)
            {
            case Level::Trace: return "TRACE";
            case Level::Debug: return "DEBUG";
            case Level::Info:  return "INFO ";
            case Level::Warn:  return "WARN ";
            case Level::Error: return "ERROR";
            case Level::Fatal: return "FATAL";
            }
            return "?????";
        }

        const char* ExceptionName(DWORD code)
        {
            switch (code)
            {
            case EXCEPTION_ACCESS_VIOLATION:         return "ACCESS_VIOLATION";
            case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:    return "ARRAY_BOUNDS_EXCEEDED";
            case EXCEPTION_BREAKPOINT:               return "BREAKPOINT";
            case EXCEPTION_DATATYPE_MISALIGNMENT:    return "DATATYPE_MISALIGNMENT";
            case EXCEPTION_FLT_DENORMAL_OPERAND:     return "FLT_DENORMAL_OPERAND";
            case EXCEPTION_FLT_DIVIDE_BY_ZERO:       return "FLT_DIVIDE_BY_ZERO";
            case EXCEPTION_FLT_INEXACT_RESULT:       return "FLT_INEXACT_RESULT";
            case EXCEPTION_FLT_INVALID_OPERATION:    return "FLT_INVALID_OPERATION";
            case EXCEPTION_FLT_OVERFLOW:             return "FLT_OVERFLOW";
            case EXCEPTION_FLT_STACK_CHECK:          return "FLT_STACK_CHECK";
            case EXCEPTION_FLT_UNDERFLOW:            return "FLT_UNDERFLOW";
            case EXCEPTION_ILLEGAL_INSTRUCTION:      return "ILLEGAL_INSTRUCTION";
            case EXCEPTION_IN_PAGE_ERROR:            return "IN_PAGE_ERROR";
            case EXCEPTION_INT_DIVIDE_BY_ZERO:       return "INT_DIVIDE_BY_ZERO";
            case EXCEPTION_INT_OVERFLOW:             return "INT_OVERFLOW";
            case EXCEPTION_INVALID_DISPOSITION:      return "INVALID_DISPOSITION";
            case EXCEPTION_NONCONTINUABLE_EXCEPTION: return "NONCONTINUABLE_EXCEPTION";
            case EXCEPTION_PRIV_INSTRUCTION:         return "PRIV_INSTRUCTION";
            case EXCEPTION_SINGLE_STEP:              return "SINGLE_STEP";
            case EXCEPTION_STACK_OVERFLOW:           return "STACK_OVERFLOW";
            case EXCEPTION_GUARD_PAGE:               return "GUARD_PAGE";
            case EXCEPTION_INVALID_HANDLE:           return "INVALID_HANDLE";
            case 0xE06D7363:                         return "CXX_EXCEPTION";
            case 0x406D1388:                         return "THREAD_NAME";
            }
            return "UNKNOWN";
        }

        void ResolveOwnModuleRange()
        {
            HMODULE self = nullptr;
            if (!GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(&ResolveOwnModuleRange),
                &self))
                return;

            const auto base = reinterpret_cast<std::uintptr_t>(self);
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(self);
            if (dos->e_magic != IMAGE_DOS_SIGNATURE)
                return;

            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE)
                return;

            g_moduleBase = base;
            g_moduleEnd = base + nt->OptionalHeader.SizeOfImage;
        }

        void Emit(const char* text, std::size_t length)
        {
            OutputDebugStringA(text);

            std::lock_guard<std::mutex> lock(g_writeMutex);
            if (g_file == INVALID_HANDLE_VALUE)
                return;

            DWORD written = 0;
            WriteFile(g_file, text, static_cast<DWORD>(length), &written, nullptr);
        }

        void EmitLine(Level level, const char* function, const char* message)
        {
            SYSTEMTIME time{};
            GetLocalTime(&time);

            char line[2048];
            const int length = _snprintf_s(
                line, sizeof(line), _TRUNCATE,
                "[%02u:%02u:%02u.%03u][%5lu:%5lu][%s] %s: %s\r\n",
                time.wHour, time.wMinute, time.wSecond, time.wMilliseconds,
                GetCurrentProcessId(), GetCurrentThreadId(),
                LevelName(level),
                function ? function : "?",
                message ? message : "");

            if (length > 0)
                Emit(line, static_cast<std::size_t>(length));
        }

        void EmitRaw(const char* message)
        {
            char line[2048];
            const int length = _snprintf_s(line, sizeof(line), _TRUNCATE, "%s\r\n", message);
            if (length > 0)
                Emit(line, static_cast<std::size_t>(length));
        }

        bool SafeReadPointer(const void* address, std::uintptr_t* out)
        {
            __try
            {
                *out = *static_cast<const std::uintptr_t*>(address);
                return true;
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                return false;
            }
        }

        void FormatAddress(std::uintptr_t address, char* buffer, std::size_t size)
        {
            HMODULE module = nullptr;
            if (GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(address),
                &module) && module)
            {
                wchar_t widePath[MAX_PATH]{};
                if (GetModuleFileNameW(module, widePath, MAX_PATH))
                {
                    const wchar_t* name = widePath;
                    for (const wchar_t* cursor = widePath; *cursor; ++cursor)
                        if (*cursor == L'\\' || *cursor == L'/')
                            name = cursor + 1;

                    char narrow[MAX_PATH]{};
                    WideCharToMultiByte(CP_UTF8, 0, name, -1, narrow, sizeof(narrow) - 1, nullptr, nullptr);

                    _snprintf_s(buffer, size, _TRUNCATE, "0x%016llX %s+0x%llX",
                        static_cast<unsigned long long>(address),
                        narrow,
                        static_cast<unsigned long long>(address - reinterpret_cast<std::uintptr_t>(module)));
                    return;
                }
            }

            _snprintf_s(buffer, size, _TRUNCATE, "0x%016llX <unknown>",
                static_cast<unsigned long long>(address));
        }

        int CaptureStack(const CONTEXT& source, std::uintptr_t* frames, int maxFrames)
        {
            CONTEXT context = source;
            UNWIND_HISTORY_TABLE history{};
            int count = 0;

            while (count < maxFrames && context.Rip)
            {
                frames[count++] = static_cast<std::uintptr_t>(context.Rip);

                DWORD64 imageBase = 0;
                PRUNTIME_FUNCTION function = RtlLookupFunctionEntry(context.Rip, &imageBase, &history);

                if (!function)
                {
                    std::uintptr_t returnAddress = 0;
                    if (!SafeReadPointer(reinterpret_cast<const void*>(context.Rsp), &returnAddress) || !returnAddress)
                        break;

                    context.Rip = returnAddress;
                    context.Rsp += sizeof(void*);
                    continue;
                }

                PVOID handlerData = nullptr;
                DWORD64 establisherFrame = 0;
                RtlVirtualUnwind(
                    UNW_FLAG_NHANDLER, imageBase, context.Rip, function,
                    &context, &handlerData, &establisherFrame, nullptr);

                if (!context.Rip)
                    break;
            }

            return count;
        }

        void LogCrash(const char* function, EXCEPTION_POINTERS* pointers, Level level)
        {
            if (!pointers || !pointers->ExceptionRecord || !pointers->ContextRecord)
            {
                EmitLine(level, function, "crash with no exception information");
                return;
            }

            const EXCEPTION_RECORD& record = *pointers->ExceptionRecord;
            const CONTEXT& context = *pointers->ContextRecord;

            char scratch[512];

            _snprintf_s(scratch, sizeof(scratch), _TRUNCATE,
                "CRASH code=0x%08lX %s flags=0x%08lX",
                record.ExceptionCode, ExceptionName(record.ExceptionCode), record.ExceptionFlags);
            EmitLine(level, function, scratch);

            char addressText[320];
            FormatAddress(reinterpret_cast<std::uintptr_t>(record.ExceptionAddress), addressText, sizeof(addressText));
            _snprintf_s(scratch, sizeof(scratch), _TRUNCATE, "  faulting instruction : %s", addressText);
            EmitRaw(scratch);

            if ((record.ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
                 record.ExceptionCode == EXCEPTION_IN_PAGE_ERROR) &&
                record.NumberParameters >= 2)
            {
                const char* operation = "unknown";
                switch (record.ExceptionInformation[0])
                {
                case 0: operation = "read from";  break;
                case 1: operation = "write to";   break;
                case 8: operation = "execute at"; break;
                }

                _snprintf_s(scratch, sizeof(scratch), _TRUNCATE,
                    "  attempted %s 0x%016llX",
                    operation,
                    static_cast<unsigned long long>(record.ExceptionInformation[1]));
                EmitRaw(scratch);
            }

            EmitRaw("  registers:");
            _snprintf_s(scratch, sizeof(scratch), _TRUNCATE,
                "    rax=%016llX rbx=%016llX rcx=%016llX rdx=%016llX",
                context.Rax, context.Rbx, context.Rcx, context.Rdx);
            EmitRaw(scratch);
            _snprintf_s(scratch, sizeof(scratch), _TRUNCATE,
                "    rsi=%016llX rdi=%016llX rbp=%016llX rsp=%016llX",
                context.Rsi, context.Rdi, context.Rbp, context.Rsp);
            EmitRaw(scratch);
            _snprintf_s(scratch, sizeof(scratch), _TRUNCATE,
                "    r8 =%016llX r9 =%016llX r10=%016llX r11=%016llX",
                context.R8, context.R9, context.R10, context.R11);
            EmitRaw(scratch);
            _snprintf_s(scratch, sizeof(scratch), _TRUNCATE,
                "    r12=%016llX r13=%016llX r14=%016llX r15=%016llX",
                context.R12, context.R13, context.R14, context.R15);
            EmitRaw(scratch);
            _snprintf_s(scratch, sizeof(scratch), _TRUNCATE,
                "    rip=%016llX eflags=%08lX cs=%04X ss=%04X",
                context.Rip, context.EFlags, context.SegCs, context.SegSs);
            EmitRaw(scratch);

            std::uintptr_t frames[kMaxStackFrames]{};
            const int frameCount = CaptureStack(context, frames, kMaxStackFrames);

            EmitRaw("  stack:");
            for (int i = 0; i < frameCount; ++i)
            {
                FormatAddress(frames[i], addressText, sizeof(addressText));
                _snprintf_s(scratch, sizeof(scratch), _TRUNCATE, "   [%02d] %s", i, addressText);
                EmitRaw(scratch);
            }

            if (frameCount == 0)
                EmitRaw("   <stack unavailable>");
        }

        LONG CALLBACK VectoredHandler(EXCEPTION_POINTERS* pointers)
        {
            if (g_moduleBase && pointers && pointers->ExceptionRecord)
            {
                const auto address = reinterpret_cast<std::uintptr_t>(pointers->ExceptionRecord->ExceptionAddress);
                const DWORD code = pointers->ExceptionRecord->ExceptionCode;

                const bool ours = address >= g_moduleBase && address < g_moduleEnd;
                const bool interesting = code != 0xE06D7363 && code != 0x406D1388 &&
                                         code != EXCEPTION_BREAKPOINT && code != EXCEPTION_SINGLE_STEP;

                if (ours && interesting)
                    LogCrash("VectoredHandler", pointers, Level::Error);
            }

            return EXCEPTION_CONTINUE_SEARCH;
        }

        LONG CALLBACK UnhandledFilter(EXCEPTION_POINTERS* pointers)
        {
            LogCrash("UnhandledException", pointers, Level::Fatal);

            if (g_previousFilter)
                return g_previousFilter(pointers);

            return EXCEPTION_CONTINUE_SEARCH;
        }
    }

    void Initialize()
    {
        bool expected = false;
        if (!g_initialized.compare_exchange_strong(expected, true))
            return;

        Paths::EnsureDirectories();

        {
            std::lock_guard<std::mutex> lock(g_writeMutex);
            g_file = CreateFileW(
                Paths::LogFile().c_str(),
                FILE_APPEND_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                nullptr);
        }

        ResolveOwnModuleRange();

        g_vectoredHandler = AddVectoredExceptionHandler(1, VectoredHandler);
        g_previousFilter = SetUnhandledExceptionFilter(UnhandledFilter);

        EmitRaw("");
        EmitRaw("========================================================================");

        wchar_t wideImage[MAX_PATH]{};
        GetModuleFileNameW(nullptr, wideImage, MAX_PATH);
        char image[MAX_PATH]{};
        WideCharToMultiByte(CP_UTF8, 0, wideImage, -1, image, sizeof(image) - 1, nullptr, nullptr);

        WriteFormat(Level::Info, "Logging::Initialize",
            "logging started; host=%s pid=%lu module=0x%016llX-0x%016llX",
            image,
            GetCurrentProcessId(),
            static_cast<unsigned long long>(g_moduleBase),
            static_cast<unsigned long long>(g_moduleEnd));
    }

    void Shutdown()
    {
        bool expected = true;
        if (!g_initialized.compare_exchange_strong(expected, false))
            return;

        WriteFormat(Level::Info, "Logging::Shutdown", "logging stopped");

        if (g_vectoredHandler)
        {
            RemoveVectoredExceptionHandler(g_vectoredHandler);
            g_vectoredHandler = nullptr;
        }

        SetUnhandledExceptionFilter(g_previousFilter);
        g_previousFilter = nullptr;

        std::lock_guard<std::mutex> lock(g_writeMutex);
        if (g_file != INVALID_HANDLE_VALUE)
        {
            CloseHandle(g_file);
            g_file = INVALID_HANDLE_VALUE;
        }
    }

    void SetMinimumLevel(Level level)
    {
        g_minimumLevel.store(level);
    }

    Level MinimumLevel()
    {
        return g_minimumLevel.load();
    }

    void Write(Level level, const char* function, const std::string& message)
    {
        if (level < g_minimumLevel.load())
            return;

        EmitLine(level, function, message.c_str());
    }

    void WriteFormat(Level level, const char* function, const char* format, ...)
    {
        if (level < g_minimumLevel.load())
            return;

        char message[1536];

        va_list args;
        va_start(args, format);
        _vsnprintf_s(message, sizeof(message), _TRUNCATE, format, args);
        va_end(args);

        EmitLine(level, function, message);
    }

    std::string DescribeAddress(const void* address)
    {
        char buffer[320];
        FormatAddress(reinterpret_cast<std::uintptr_t>(address), buffer, sizeof(buffer));
        return buffer;
    }

    int CrashFilter(const char* function, EXCEPTION_POINTERS* pointers)
    {
        LogCrash(function, pointers, Level::Fatal);
        return EXCEPTION_EXECUTE_HANDLER;
    }

    ScopedTrace::ScopedTrace(const char* function)
        : function_(function)
        , startTicks_(GetTickCount64())
    {
        if (Level::Trace >= g_minimumLevel.load())
            EmitLine(Level::Trace, function_, "enter");
    }

    ScopedTrace::~ScopedTrace()
    {
        if (Level::Trace < g_minimumLevel.load())
            return;

        char message[128];
        _snprintf_s(message, sizeof(message), _TRUNCATE,
            "leave (%llu ms)",
            static_cast<unsigned long long>(GetTickCount64() - startTicks_));
        EmitLine(Level::Trace, function_, message);
    }
}
