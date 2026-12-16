// muzzle.h — static patch set: everything that must be dead before
// the client's TLS watchdogs open their eyes.

#pragma once

#include <cstddef>

namespace fem {
namespace muzzle {

// applies the full muzzle. returns false only when a boot-critical
// patch refused; best-effort patches log and move on.
bool silence_all();

// reports per-site status through the trace sink (diagnostics only).
std::size_t silent_sites();

} // namespace muzzle
} // namespace fem
