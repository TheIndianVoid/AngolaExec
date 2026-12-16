#pragma once

#include <cstdint>
#include <string>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace Logging
{
    enum class Level
    {
        Trace,
        Debug,
        Info,
        Warn,
        Error,
        Fatal
    };

    void Initialize();
    void Shutdown();

    void SetMinimumLevel(Level level);
    Level MinimumLevel();

    void Write(Level level, const char* function, const std::string& message);
    void WriteFormat(Level level, const char* function, const char* format, ...);

    std::string DescribeAddress(const void* address);

    int CrashFilter(const char* function, EXCEPTION_POINTERS* pointers);

    class ScopedTrace
    {
    public:
        ScopedTrace(const char* function);
        ~ScopedTrace();

    private:
        const char* function_;
        std::uint64_t startTicks_;
    };
}

#define MIST_LOG(level, ...)  ::Logging::WriteFormat(level, __FUNCTION__, __VA_ARGS__)
#define MIST_TRACE(...)       MIST_LOG(::Logging::Level::Trace, __VA_ARGS__)
#define MIST_DEBUG(...)       MIST_LOG(::Logging::Level::Debug, __VA_ARGS__)
#define MIST_INFO(...)        MIST_LOG(::Logging::Level::Info,  __VA_ARGS__)
#define MIST_WARN(...)        MIST_LOG(::Logging::Level::Warn,  __VA_ARGS__)
#define MIST_ERROR(...)       MIST_LOG(::Logging::Level::Error, __VA_ARGS__)
#define MIST_FATAL(...)       MIST_LOG(::Logging::Level::Fatal, __VA_ARGS__)

#define MIST_SCOPE()          ::Logging::ScopedTrace mist_scope_trace_(__FUNCTION__)
#define MIST_CRASH_FILTER()   ::Logging::CrashFilter(__FUNCTION__, GetExceptionInformation())
