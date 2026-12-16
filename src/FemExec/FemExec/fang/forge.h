// forge.h — the vectored handler that answers hyperion's fault calls.

#pragma once

#include <windows.h>

namespace fem {
namespace forge {

bool arm();     // install the handler at dispatch priority
void disarm();  // remove on unload

} // namespace forge
} // namespace fem
