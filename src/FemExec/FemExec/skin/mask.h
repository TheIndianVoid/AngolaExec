// mask.h — account identity spoofing through the client's json writer.

#pragma once

namespace fem {
namespace mask {

// install the CAS hook on the identity writer. returns false when
// the site signature moved (build drift).
bool hook();

// remove the hook and free the trampoline.
void unhook();

} // namespace mask
} // namespace fem
