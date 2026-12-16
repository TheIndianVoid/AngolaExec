// answers.h — the bodies behind the fault services.

#pragma once

#include <windows.h>
#include <cstdint>
#include "../atlas/atlas.h"

namespace fem {
namespace answers {

// one-time setup (sha256 provider for the challenge forge).
bool prime();

// serve one dispatched fault. returns false when the response could
// not be built; outRax receives the status the client should see in
// rax (records/attest report real NTSTATUS-style codes).
bool serve(off::SvcKind kind, CONTEXT *cx, std::uint64_t *outRax);

// the unlisted-fault fallbacks, shared with the forge.
std::uint64_t attest(CONTEXT *cx);
void timing(CONTEXT *cx);
void banner(CONTEXT *cx);

} // namespace answers
} // namespace fem
