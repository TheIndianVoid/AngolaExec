#pragma once

#include <include.hpp>

namespace ConsoleLib {
    int rconsolestub(lua_State* L)
    {
        return 0;
    }

    void Load(lua_State* L)
    {
        globals::RegisterGlobal(L, envobfuscate("consolecreate").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("rconsolecreate").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("consoleprint").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("rconsoleprint").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("consoleclear").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("rconsoleclear").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("consolesettitle").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("rconsolesettitle").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("consolename").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("rconsolename").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("consoledestroy").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("rconsoledestroy").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("rconsoleinput").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("consoleinput").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("rconsoletopmost").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("consoletopmost").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("rconsoleinfo").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("consoleinfo").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("rconsolewarn").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("consolewarn").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("rconsoleerr").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("consoleerr").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("rconsolehidden").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("rconsolehide").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("consolehide").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("rconsoleshow").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("consoleshow").decrypt().c_str(), ConsoleLib::rconsolestub);

        globals::RegisterGlobal(L, envobfuscate("rconsoletoggle").decrypt().c_str(), ConsoleLib::rconsolestub);
        globals::RegisterGlobal(L, envobfuscate("consoletoggle").decrypt().c_str(), ConsoleLib::rconsolestub);
    }
}