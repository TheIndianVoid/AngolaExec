#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace security {
    namespace detail {

        constexpr std::uint64_t mix(std::uint64_t x) noexcept {
            x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ull;
            x = (x ^ (x >> 27)) * 0x94D049BB133111EBull;
            return x ^ (x >> 31);
        }

        constexpr std::uint8_t key_byte(std::uint64_t key, std::size_t index) noexcept {
            return static_cast<std::uint8_t>(mix(key + index) >> ((index & 7u) * 8u));
        }

        template <std::size_t N>
        consteval auto encrypt(const char(&text)[N], std::uint64_t key) noexcept {
            std::array<std::uint8_t, N> out{};
            for (std::size_t i = 0; i < N; ++i)
                out[i] = static_cast<std::uint8_t>(text[i]) ^ key_byte(key, i);
            return out;
        }

    } 

    template <std::size_t N, std::uint64_t Key>
    class string {
    public:
        consteval string(const char(&text)[N]) noexcept
            : cipher_(detail::encrypt(text, Key)) {
        }

        class plain {
        public:
            plain(const plain&) = delete;
            plain& operator=(const plain&) = delete;

            ~plain() {
                volatile char* p = buffer_.data();
                for (std::size_t i = 0; i < N; ++i) p[i] = '\0';
            }

            [[nodiscard]] const char* c_str() const noexcept { return buffer_.data(); }
            [[nodiscard]] std::string_view view() const noexcept { return { buffer_.data(), N - 1 }; }

        private:
            friend class string;

            explicit plain(const std::array<std::uint8_t, N>& cipher) noexcept {
                volatile char* p = buffer_.data();
                for (std::size_t i = 0; i < N; ++i)
                    p[i] = static_cast<char>(cipher[i] ^ detail::key_byte(Key, i));
            }

            std::array<char, N> buffer_{};
        };

        [[nodiscard]] plain decrypt() const noexcept { return plain{ cipher_ }; }
        [[nodiscard]] static constexpr std::size_t size() noexcept { return N - 1; }

    private:
        std::array<std::uint8_t, N> cipher_;
    };

}

#define OBFUSCATE_SEED(salt) \
    (::security::detail::mix(((__COUNTER__ + 1ull) * 0x9E3779B97F4A7C15ull) ^ (salt)))

#define obfuscate(s)    (::security::string<sizeof(s), OBFUSCATE_SEED(0)>(s))
#define envobfuscate(s) (::security::string<sizeof(s), OBFUSCATE_SEED(0x5A5AA5A5A5A5A5A5ull)>(s))