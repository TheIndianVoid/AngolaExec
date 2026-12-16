#include <include.hpp>

void main(HMODULE module)
{
    Logging::Initialize();
    MIST_INFO("module attached at %s", Logging::DescribeAddress(module).c_str());

    TpHandler::Load();
}

BOOL APIENTRY DllMain(HMODULE module, DWORD  reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(module);
        std::thread(main, module).detach();
    }

    return TRUE;
}
