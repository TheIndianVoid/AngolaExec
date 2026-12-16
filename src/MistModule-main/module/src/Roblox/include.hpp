#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <queue>
#include <mutex>
#include <atomic>
#include <thread>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <algorithm>
#include <sstream>
#include <utility>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <filesystem>
#include <fstream>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <WinSock2.h>
#include <WS2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include <lua.h>
#include <lualib.h>
#include <lstate.h>
#include <lapi.h>
#include <lobject.h>
#include <lgc.h>
#include <ldo.h>
#include <lfunc.h>
#include <Luau/Compiler.h>
#include <Luau/BytecodeUtils.h>
#include <Luau/BytecodeBuilder.h>

#include <../Security/Xorstr.hpp>
#include <../Common/Paths.hpp>
#include <../Logging/Logger.hpp>
#include <nlohmann/json.hpp>
#include "cpr/cpr.h"

#include <src/Roblox/Update/Update.hpp>
#include <src/Roblox/Globale.hpp>
#include <TaskScheduler/TaskScheduler.hpp>
#include <Environment/Environment.hpp>
#include <Execution/Execution.hpp>
#include <Execution/Yielding/Yielding.hpp>
#include <TaskScheduler/Scheduler/Scheduler.hpp>
#include <../Communications/Coms.hpp>
#include <TPHandler/TPHandler.hpp>

// cryptopp stripped — auth system removed
#include <zstd/xxhash.h>
#include <zstd/zstd.h>