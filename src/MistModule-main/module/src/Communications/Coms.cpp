#include <fstream>
#include <sstream>
#include <thread>
#include <chrono>
#include <string>
#include <cstdio>

#include <Include.hpp>

namespace
{
    std::string ReadScript()
    {
        const auto path = Paths::ExecScript();

        std::ifstream file(path, std::ios::binary);
        if (!file.is_open())
        {
            MIST_WARN("script file could not be opened");
            return {};
        }

        std::ostringstream buffer;
        buffer << file.rdbuf();
        return buffer.str();
    }
}

void Communication::Initialize()
{
    MIST_SCOPE();

    Paths::EnsureDirectories();

    char root[MAX_PATH]{};
    WideCharToMultiByte(CP_UTF8, 0, Paths::Root().c_str(), -1, root, sizeof(root) - 1, nullptr, nullptr);
    MIST_INFO("communication channel root: %s", root);

    std::thread([]
        {
            MIST_INFO("poll thread started");

            const auto flagPath = Paths::ExecFlag();
            std::uint64_t served = 0;

            while (true)
            {
                std::error_code ec;
                if (std::filesystem::exists(flagPath, ec))
                {
                    std::filesystem::remove(flagPath, ec);
                    if (ec)
                        MIST_WARN("failed to clear execute flag: %s", ec.message().c_str());

                    const std::string script = ReadScript();
                    if (script.empty())
                    {
                        MIST_WARN("execute flag raised but script was empty");
                    }
                    else
                    {
                        ++served;
                        MIST_INFO("queueing script #%llu (%zu bytes)",
                            static_cast<unsigned long long>(served), script.size());
                        Scheduler::Execute(script);
                    }
                }

                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }).detach();
}
