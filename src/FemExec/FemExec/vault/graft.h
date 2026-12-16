// graft.h — write the plaintext image back where it belongs.

#pragma once

#include "vault.h"

namespace fem {
namespace graft {

// copy the payload text into .text (honoring the page map), zero the
// raw-alignment pad, and lay the exception directory down.
bool sew(const vault::Vault &v);

// normalize .text and tempest section characteristics so the restored
// image executes cleanly.
bool sections();

} // namespace graft
} // namespace fem
