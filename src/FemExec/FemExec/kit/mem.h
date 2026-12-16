// mem.h — low-level write, patch and control-flow helpers.

#pragma once

#include <windows.h>
#include <cstddef>
#include <cstdint>

namespace fem {

// chunked write with protection juggling; restores `prot` on the way out.
bool wr(void *dst, const void *src, std::size_t size, DWORD prot);

// small in-place value poke through a temporary RW window.
bool poke(void *slot, const void *val, std::size_t size);

// byte patch with signature guard: only applies when `old` matches,
// no-ops when the site already holds `neu`. returns true when the
// desired bytes are in place on exit.
bool seal(void *at, const unsigned char *old, const unsigned char *neu, std::size_t size);

// CFG: mark the 16-byte slot at ptr as a valid indirect call target.
bool permit(void *ptr);

// builders.
void jmp_abs(unsigned char out[12], const void *target);          // mov rax,t; jmp rax
bool jmp_rel(void *from, const void *to, DWORD prot);             // e9 rel32 + nops (12B)

// 16-byte compare-and-swap patcher for live code.
bool cas16(unsigned char *at, const unsigned char expect[16], const unsigned char desire[16]);

// xorshift32 stepped in place; returns the new state.
std::uint32_t roll(std::uint32_t &state);

// crc32 (no table dependency on the loader).
std::uint32_t crc32(const void *buf, std::size_t len);

// .text page index helpers.
std::size_t page_count();
bool page_mapped(const unsigned char *map, std::size_t page);

} // namespace fem
