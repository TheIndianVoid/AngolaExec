// crypto.h — ChaCha20-Poly1305 sealing for the telemetry answer.

#pragma once

#include <cstddef>
#include <cstdint>

namespace fem {

// RFC 8439 ChaCha20 block, 5x26-bit Poly1305, Base64, and the
// 261-byte sealed telemetry packet the Records service expects.
void chacha20_block(const std::uint8_t key[32], std::uint32_t counter,
                    const std::uint8_t nonce[12], std::uint8_t out[64]);

void poly1305_mac(const std::uint8_t key[32], const std::uint8_t *msg,
                 std::size_t len, std::uint8_t outTag[16]);

std::size_t b64_encode(const std::uint8_t *in, std::size_t len,
                       char *out, std::size_t outCap);

bool build_sealed_telemetry_261(std::uint8_t out[261], std::size_t *outLen);

} // namespace fem
