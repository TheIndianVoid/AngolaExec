// lattice.h — rebuild the client's import lattice with genuine APIs.

#pragma once

namespace fem {
namespace lattice {

// resolve every atlas import to its real system address, apply the
// flesh/vanish interceptors, and poke the slots. returns false when
// a slot could not be filled (fail closed: a broken IAT is a dead
// client, not a degraded one).
bool weave();

} // namespace lattice
} // namespace fem
