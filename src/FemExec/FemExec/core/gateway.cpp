// gateway.cpp — module entry and the client-facing export.

#include "../conf/tune.h"
#include "../kit/log.h"
#include "state.h"
#include "liftoff.h"

#include <windows.h>

// the violation landing pad — a volatile reference at attach keeps the
// linker from discarding the .text$00 segment under /OPT:REF.
extern "C" const unsigned char g_ViolationPad[];

namespace fem {

St g = {};

} // namespace fem

// the one import the client holds against this module's name.
extern "C" __declspec(dllexport) int
run(void)
{
    return 1;
}

BOOL WINAPI
DllMain(HINSTANCE inst, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        // touch the pad so the section stays linked and mapped hot.
        (void)reinterpret_cast<const volatile unsigned char *>(g_ViolationPad)[0];
        FEM_SAY("attach");
        fem::g.self = inst;
        DisableThreadLibraryCalls(inst);
        fem::g.base = reinterpret_cast<unsigned char *>(GetModuleHandleW(nullptr));
        if (!fem::g.base) {
            FEM_SAY("FAIL base");
            return FALSE;
        }
        QueryPerformanceCounter(&fem::g.t0);
        if (!fem::ignite()) {
            FEM_SAY("FAIL ignite");
            return FALSE;
        }
        FEM_SAY("attach ok");
        return TRUE;
    }
    if (reason == DLL_PROCESS_DETACH) {
        fem::unwind();
    }
    return TRUE;
}
