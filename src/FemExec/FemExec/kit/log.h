// log.h — compile-time trace. ODS sink only: no files, no console, no handles.

#pragma once

#include "../conf/tune.h"

namespace fem {

void say(const char *text);   // no-op unless kTrace

} // namespace fem

#define FEM_SAY(txt) do { if constexpr (fem::kTrace) fem::say(txt); } while (0)
