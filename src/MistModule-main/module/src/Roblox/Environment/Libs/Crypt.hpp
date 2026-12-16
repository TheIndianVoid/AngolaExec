#pragma once

#include <include.hpp>
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

namespace Crypt {
    namespace HelpFunctions
    {
        std::string b64encode(const std::string& data) {
            DWORD len = 0;
            CryptBinaryToStringA((const BYTE*)data.data(), (DWORD)data.size(), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &len);
            std::string out(len, 0);
            CryptBinaryToStringA((const BYTE*)data.data(), (DWORD)data.size(), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, out.data(), &len);
            while (!out.empty() && (out.back() == '\0' || out.back() == '\n' || out.back() == '\r')) out.pop_back();
            return out;
        }

        std::string b64decode(const std::string& data) {
            DWORD len = 0;
            CryptStringToBinaryA(data.c_str(), (DWORD)data.size(), CRYPT_STRING_BASE64, nullptr, &len, nullptr, nullptr);
            std::string out(len, 0);
            CryptStringToBinaryA(data.c_str(), (DWORD)data.size(), CRYPT_STRING_BASE64, (BYTE*)out.data(), &len, nullptr, nullptr);
            out.resize(len);
            return out;
        }

        static constexpr std::size_t MAX_RANDOM_SIZE = 1048576;
        static constexpr std::size_t REQUIRED_KEY_LENGTH = 32;
        static constexpr std::size_t REQUIRED_IV_LENGTH = 16;

        void generateRandomBytes(void* buf, size_t len) {
            BCryptGenRandom(nullptr, (PUCHAR)buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        }

        std::string generatebytes(std::size_t size) {
            if (size == 0 || size > MAX_RANDOM_SIZE) return "";
            std::string bytes(size, 0);
            generateRandomBytes(bytes.data(), size);
            return b64encode(bytes);
        }

        std::string generatekey() {
            return generatebytes(REQUIRED_KEY_LENGTH);
        }

        std::string RamdonString(int len) {
            static const std::string chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890";
            std::string str;
            str.reserve(len);
            for (int i = 0; i < len; ++i) {
                uint32_t r;
                generateRandomBytes(&r, sizeof(r));
                str += chars[r % chars.length()];
            }
            return str;
        }

        enum crypt_modes {
            AES_CBC, AES_CFB, AES_CTR, AES_OFB, AES_GCM, AES_EAX,
            BF_CBC, BF_CFB, BF_OFB
        };

        enum hash_modes {
            MD5, SHA1, SHA224, SHA256, SHA384, SHA512,
            SHA3_224, SHA3_256, SHA3_384, SHA3_512,
        };

        std::map<std::string, hash_modes> HashTranslationMap = {
            { "md5", MD5 }, { "sha1", SHA1 },
            { "sha224", SHA224 }, { "sha256", SHA256 }, { "sha384", SHA384 }, { "sha512", SHA512 },
            { "sha3_224", SHA3_224 }, { "sha3-224", SHA3_224 },
            { "sha3_256", SHA3_256 }, { "sha3-256", SHA3_256 },
            { "sha3_384", SHA3_384 }, { "sha3-384", SHA3_384 },
            { "sha3_512", SHA3_512 }, { "sha3-512", SHA3_512 },
        };

        std::map<std::string, crypt_modes> crypt_translation_map = {
           { "cbc", AES_CBC }, { "cfb", AES_CFB }, { "ctr", AES_CTR }, { "ofb", AES_OFB },
           { "gcm", AES_GCM }, { "eax", AES_EAX },
           { "aes-cbc", AES_CBC }, { "aes_cbc", AES_CBC },
           { "aes-cfb", AES_CFB }, { "aes_cfb", AES_CFB },
           { "aes-ctr", AES_CTR }, { "aes_ctr", AES_CTR },
           { "aes-ofb", AES_OFB }, { "aes_ofb", AES_OFB },
           { "aes-gcm", AES_GCM }, { "aes_gcm", AES_GCM },
           { "aes-eax", AES_EAX }, { "aes_eax", AES_EAX },
           { "blowfish-cbc", BF_CBC }, { "blowfish_cbc", BF_CBC }, { "bf-cbc", BF_CBC }, { "bf_cbc", BF_CBC },
           { "blowfish-cfb", BF_CFB }, { "blowfish_cfb", BF_CFB }, { "bf-cfb", BF_CFB }, { "bf_cfb", BF_CFB },
           { "blowfish-ofb", BF_OFB }, { "blowfish_ofb", BF_OFB }, { "bf-ofb", BF_OFB }, { "bf_ofb", BF_OFB },
        };

        std::map<std::string, hash_modes> hash_translation_map = {
            { "md5", MD5 }, { "sha1", SHA1 },
            { "sha224", SHA224 }, { "sha256", SHA256 }, { "sha384", SHA384 }, { "sha512", SHA512 },
            { "sha-224", SHA224 }, { "sha-256", SHA256 }, { "sha-384", SHA384 }, { "sha-512", SHA512 },
            { "sha_224", SHA224 }, { "sha_256", SHA256 }, { "sha_384", SHA384 }, { "sha_512", SHA512 },
            { "sha3-224", SHA3_224 }, { "sha3_224", SHA3_224 },
            { "sha3-256", SHA3_256 }, { "sha3_256", SHA3_256 },
            { "sha3-384", SHA3_384 }, { "sha3_384", SHA3_384 },
            { "sha3-512", SHA3_512 }, { "sha3_512", SHA3_512 },
        };

        static std::string hexEncode(const uint8_t* data, size_t len) {
            static const char hex[] = "0123456789abcdef";
            std::string out;
            out.reserve(len * 2);
            for (size_t i = 0; i < len; i++) {
                out += hex[data[i] >> 4];
                out += hex[data[i] & 0xf];
            }
            return out;
        }

        static std::string bcryptHash(LPCWSTR algId, const std::string& input) {
            BCRYPT_ALG_HANDLE hAlg = nullptr;
            BCRYPT_HASH_HANDLE hHash = nullptr;
            BCryptOpenAlgorithmProvider(&hAlg, algId, nullptr, 0);
            DWORD hashLen = 0, cbData = 0;
            BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &cbData, 0);
            std::vector<uint8_t> hash(hashLen);
            BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0);
            BCryptHashData(hHash, (PUCHAR)input.data(), (ULONG)input.size(), 0);
            BCryptFinishHash(hHash, hash.data(), hashLen, 0);
            BCryptDestroyHash(hHash);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return hexEncode(hash.data(), hashLen);
        }

        static std::string bcryptHmac(LPCWSTR algId, const std::string& key, const std::string& data) {
            BCRYPT_ALG_HANDLE hAlg = nullptr;
            BCRYPT_HASH_HANDLE hHash = nullptr;
            BCryptOpenAlgorithmProvider(&hAlg, algId, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
            DWORD hashLen = 0, cbData = 0;
            BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &cbData, 0);
            std::vector<uint8_t> hash(hashLen);
            BCryptCreateHash(hAlg, &hHash, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0);
            BCryptHashData(hHash, (PUCHAR)data.data(), (ULONG)data.size(), 0);
            BCryptFinishHash(hHash, hash.data(), hashLen, 0);
            BCryptDestroyHash(hHash);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return b64encode(std::string((char*)hash.data(), hashLen));
        }

        static void keccakF1600(uint64_t state[25]) {
            static constexpr uint64_t rc[24] = {
                0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
                0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
                0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
                0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
                0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
                0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
            };
            static constexpr int rotc[24] = {
                1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
                27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
            };
            static constexpr int piln[24] = {
                10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
                15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
            };
            auto rotl64 = [](uint64_t x, int n) -> uint64_t {
                return (x << n) | (x >> (64 - n));
            };
            for (int r = 0; r < 24; ++r) {
                uint64_t bc[5];
                for (int i = 0; i < 5; ++i)
                    bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
                for (int i = 0; i < 5; ++i) {
                    const uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
                    for (int j = 0; j < 25; j += 5)
                        state[j + i] ^= t;
                }
                uint64_t t = state[1];
                for (int i = 0; i < 24; ++i) {
                    const int j = piln[i];
                    const uint64_t tmp = state[j];
                    state[j] = rotl64(t, rotc[i]);
                    t = tmp;
                }
                for (int j = 0; j < 25; j += 5) {
                    for (int i = 0; i < 5; ++i) bc[i] = state[j + i];
                    for (int i = 0; i < 5; ++i)
                        state[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
                }
                state[0] ^= rc[r];
            }
        }

        static std::string sha3Hash(const std::string& input, size_t rateBytes, size_t digestBytes) {
            uint64_t state[25]{};
            const uint8_t* data = reinterpret_cast<const uint8_t*>(input.data());
            size_t remaining = input.size();
            size_t offset = 0;

            while (remaining >= rateBytes) {
                for (size_t i = 0; i < rateBytes / 8; ++i) {
                    uint64_t lane = 0;
                    std::memcpy(&lane, data + offset + i * 8, 8);
                    state[i] ^= lane;
                }
                keccakF1600(state);
                offset += rateBytes;
                remaining -= rateBytes;
            }

            uint8_t block[200]{};
            if (remaining > 0)
                std::memcpy(block, data + offset, remaining);
            block[remaining] ^= 0x06;
            block[rateBytes - 1] ^= 0x80;

            for (size_t i = 0; i < rateBytes / 8; ++i) {
                uint64_t lane = 0;
                std::memcpy(&lane, block + i * 8, 8);
                state[i] ^= lane;
            }
            keccakF1600(state);

            std::vector<uint8_t> out(digestBytes);
            size_t outOff = 0;
            while (outOff < digestBytes) {
                const size_t take = (std::min)(rateBytes, digestBytes - outOff);
                std::memcpy(out.data() + outOff, state, take);
                outOff += take;
                if (outOff < digestBytes)
                    keccakF1600(state);
            }
            return hexEncode(out.data(), out.size());
        }

        static std::string hashByMode(hash_modes mode, const std::string& input) {
            switch (mode) {
            case MD5:     return bcryptHash(BCRYPT_MD5_ALGORITHM, input);
            case SHA1:    return bcryptHash(BCRYPT_SHA1_ALGORITHM, input);
            case SHA256:  return bcryptHash(BCRYPT_SHA256_ALGORITHM, input);
            case SHA384:  return bcryptHash(BCRYPT_SHA384_ALGORITHM, input);
            case SHA512:  return bcryptHash(BCRYPT_SHA512_ALGORITHM, input);
            case SHA3_224: return sha3Hash(input, 144, 28);
            case SHA3_256: return sha3Hash(input, 136, 32);
            case SHA3_384: return sha3Hash(input, 104, 48);
            case SHA3_512: return sha3Hash(input, 72, 64);
            case SHA224: {
                // SHA224 not directly in CNG, use SHA256 and truncate to 28 bytes
                BCRYPT_ALG_HANDLE hAlg = nullptr;
                BCRYPT_HASH_HANDLE hHash = nullptr;
                BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
                uint8_t hash[32];
                BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0);
                BCryptHashData(hHash, (PUCHAR)input.data(), (ULONG)input.size(), 0);
                BCryptFinishHash(hHash, hash, 32, 0);
                BCryptDestroyHash(hHash);
                BCryptCloseAlgorithmProvider(hAlg, 0);
                return hexEncode(hash, 28);
            }
            default: return "";
            }
        }

        static bool aesEncryptCBC(const std::string& data, const std::string& key, const std::string& iv, std::string& out) {
            BCRYPT_ALG_HANDLE hAlg = nullptr;
            BCRYPT_KEY_HANDLE hKey = nullptr;
            BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0);
            BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
            BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0);
            std::vector<uint8_t> ivCopy(iv.begin(), iv.end());
            ULONG cbCipherText = 0;
            BCryptEncrypt(hKey, (PUCHAR)data.data(), (ULONG)data.size(), nullptr, ivCopy.data(), (ULONG)ivCopy.size(), nullptr, 0, &cbCipherText, BCRYPT_BLOCK_PADDING);
            std::vector<uint8_t> cipher(cbCipherText);
            ivCopy.assign(iv.begin(), iv.end());
            NTSTATUS status = BCryptEncrypt(hKey, (PUCHAR)data.data(), (ULONG)data.size(), nullptr, ivCopy.data(), (ULONG)ivCopy.size(), cipher.data(), cbCipherText, &cbCipherText, BCRYPT_BLOCK_PADDING);
            BCryptDestroyKey(hKey);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            if (status != 0) return false;
            out.assign((char*)cipher.data(), cbCipherText);
            return true;
        }

        static bool aesDecryptCBC(const std::string& data, const std::string& key, const std::string& iv, std::string& out) {
            BCRYPT_ALG_HANDLE hAlg = nullptr;
            BCRYPT_KEY_HANDLE hKey = nullptr;
            BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0);
            BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
            BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0);
            std::vector<uint8_t> ivCopy(iv.begin(), iv.end());
            ULONG cbPlainText = 0;
            BCryptDecrypt(hKey, (PUCHAR)data.data(), (ULONG)data.size(), nullptr, ivCopy.data(), (ULONG)ivCopy.size(), nullptr, 0, &cbPlainText, BCRYPT_BLOCK_PADDING);
            std::vector<uint8_t> plain(cbPlainText);
            ivCopy.assign(iv.begin(), iv.end());
            NTSTATUS status = BCryptDecrypt(hKey, (PUCHAR)data.data(), (ULONG)data.size(), nullptr, ivCopy.data(), (ULONG)ivCopy.size(), plain.data(), cbPlainText, &cbPlainText, BCRYPT_BLOCK_PADDING);
            BCryptDestroyKey(hKey);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            if (status != 0) return false;
            out.assign((char*)plain.data(), cbPlainText);
            return true;
        }

        static bool aesEncryptGCM(const std::string& data, const std::string& key, const std::string& iv, std::string& out) {
            BCRYPT_ALG_HANDLE hAlg = nullptr;
            BCRYPT_KEY_HANDLE hKey = nullptr;
            BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0);
            BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
            BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0);
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
            BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
            std::vector<uint8_t> nonce(iv.begin(), iv.end());
            uint8_t tag[16] = {};
            authInfo.pbNonce = nonce.data();
            authInfo.cbNonce = (ULONG)nonce.size();
            authInfo.pbTag = tag;
            authInfo.cbTag = 16;
            ULONG cbCipher = (ULONG)data.size();
            std::vector<uint8_t> cipher(cbCipher);
            NTSTATUS status = BCryptEncrypt(hKey, (PUCHAR)data.data(), (ULONG)data.size(), &authInfo, nullptr, 0, cipher.data(), cbCipher, &cbCipher, 0);
            BCryptDestroyKey(hKey);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            if (status != 0) return false;
            out.assign((char*)cipher.data(), cbCipher);
            out.append((char*)tag, 16);
            return true;
        }

        static bool aesDecryptGCM(const std::string& data, const std::string& key, const std::string& iv, std::string& out) {
            if (data.size() < 16) return false;
            BCRYPT_ALG_HANDLE hAlg = nullptr;
            BCRYPT_KEY_HANDLE hKey = nullptr;
            BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0);
            BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
            BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0);
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
            BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
            std::vector<uint8_t> nonce(iv.begin(), iv.end());
            size_t cipherLen = data.size() - 16;
            uint8_t tag[16];
            memcpy(tag, data.data() + cipherLen, 16);
            authInfo.pbNonce = nonce.data();
            authInfo.cbNonce = (ULONG)nonce.size();
            authInfo.pbTag = tag;
            authInfo.cbTag = 16;
            std::vector<uint8_t> plain((ULONG)cipherLen);
            ULONG cbPlain = 0;
            NTSTATUS status = BCryptDecrypt(hKey, (PUCHAR)data.data(), (ULONG)cipherLen, &authInfo, nullptr, 0, plain.data(), (ULONG)cipherLen, &cbPlain, 0);
            BCryptDestroyKey(hKey);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            if (status != 0) return false;
            out.assign((char*)plain.data(), cbPlain);
            return true;
        }
    }

    int base64encode(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TSTRING);
        size_t len;
        const char* raw = lua_tolstring(L, 1, &len);
        const std::string encoded = HelpFunctions::b64encode(std::string(raw, len));
        lua_pushlstring(L, encoded.data(), encoded.size());
        return 1;
    }

    int base64decode(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TSTRING);
        size_t len;
        const char* raw = lua_tolstring(L, 1, &len);
        const std::string decoded = HelpFunctions::b64decode(std::string(raw, len));
        lua_pushlstring(L, decoded.c_str(), decoded.size());
        return 1;
    }

    int generatebytes(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TNUMBER);
        const auto bytesSize = lua_tointeger(L, 1);
        if (bytesSize <= 0)
            luaL_argerror(L, 1, "number must be > 0");
        if (static_cast<std::size_t>(bytesSize) > HelpFunctions::MAX_RANDOM_SIZE)
            luaL_argerror(L, 1, "requested size is too large");
        std::string bytes(static_cast<std::size_t>(bytesSize), '\0');
        HelpFunctions::generateRandomBytes(bytes.data(), bytes.size());
        const std::string b64 = HelpFunctions::b64encode(bytes);
        lua_pushlstring(L, b64.c_str(), b64.size());
        return 1;
    }

    int generatekey(lua_State* L)
    {
        std::string key(HelpFunctions::REQUIRED_KEY_LENGTH, '\0');
        HelpFunctions::generateRandomBytes(key.data(), key.size());
        const std::string b64 = HelpFunctions::b64encode(key);
        lua_pushlstring(L, b64.c_str(), b64.size());
        return 1;
    }

    int hash(lua_State* L)
    {
        std::string data = luaL_checklstring(L, 1, NULL);
        std::string algo = luaL_checklstring(L, 2, NULL);
        std::transform(algo.begin(), algo.end(), algo.begin(), tolower);
        if (!HelpFunctions::HashTranslationMap.count(algo))
            luaL_argerror(L, 1, "non-existant hash algorithm");
        const auto ralgo = HelpFunctions::HashTranslationMap[algo];
        std::string h = HelpFunctions::hashByMode(ralgo, data);
        if (h.empty())
            luaL_argerror(L, 1, "unsupported hash algorithm (SHA3 not available without cryptopp)");
        lua_pushlstring(L, h.c_str(), h.size());
        return 1;
    }

    int encrypt(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TSTRING);
        luaL_checktype(L, 2, LUA_TSTRING);
        size_t dataLen = 0;
        const char* dataPtr = luaL_checklstring(L, 1, &dataLen);
        std::string data(dataPtr, dataLen);
        std::string key = lua_tostring(L, 2);
        std::string iv = luaL_optstring(L, 3, "");
        std::string mode = luaL_optstring(L, 4, "AES-GCM");

        std::string n_iv;
        if (iv.empty()) {
            n_iv = HelpFunctions::b64decode(HelpFunctions::generatekey());
        } else {
            n_iv = HelpFunctions::b64decode(iv);
        }
        key = HelpFunctions::b64decode(key);
        std::string n_mode = mode;
        std::transform(n_mode.begin(), n_mode.end(), n_mode.begin(), tolower);

        if (!HelpFunctions::crypt_translation_map.count(n_mode))
            luaL_argerrorL(L, 1, "algorithm doesn't exist");

        const auto ralgo = HelpFunctions::crypt_translation_map[n_mode];
        const bool isBlowfish = (ralgo == HelpFunctions::BF_CBC || ralgo == HelpFunctions::BF_CFB || ralgo == HelpFunctions::BF_OFB);

        if (isBlowfish || ralgo == HelpFunctions::AES_EAX || ralgo == HelpFunctions::AES_CFB || ralgo == HelpFunctions::AES_CTR || ralgo == HelpFunctions::AES_OFB)
            luaL_error(L, "this cipher mode requires cryptopp (stripped)");

        if (key.size() < 16) luaL_error(L, "invalid key length '%d' the minimum is '16'", (int)key.size());
        if (key.size() > 32) key.resize(32);
        if (n_iv.size() > HelpFunctions::REQUIRED_IV_LENGTH) n_iv.resize(HelpFunctions::REQUIRED_IV_LENGTH);
        if (n_iv.size() < HelpFunctions::REQUIRED_IV_LENGTH) luaL_error(L, "invalid iv length '%d' does not meet the requirement of '16'", (int)n_iv.size());

        std::string encrypted;
        bool ok = false;
        switch (ralgo) {
        case HelpFunctions::AES_CBC: ok = HelpFunctions::aesEncryptCBC(data, key, n_iv, encrypted); break;
        case HelpFunctions::AES_GCM: default: ok = HelpFunctions::aesEncryptGCM(data, key, n_iv, encrypted); break;
        }
        if (!ok) luaL_error(L, "encryption failed");

        std::string b64 = HelpFunctions::b64encode(encrypted);
        lua_pushlstring(L, b64.c_str(), b64.length());
        auto encodedIv = HelpFunctions::b64encode(n_iv);
        lua_pushlstring(L, encodedIv.c_str(), encodedIv.length());
        return 2;
    }

    int decrypt(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TSTRING);
        luaL_checktype(L, 2, LUA_TSTRING);
        luaL_checktype(L, 3, LUA_TSTRING);
        luaL_checktype(L, 4, LUA_TSTRING);
        size_t dataLen = 0;
        const char* dataPtr = luaL_checklstring(L, 1, &dataLen);
        std::string data(dataPtr, dataLen);
        std::string key = lua_tostring(L, 2);
        std::string iv = lua_tostring(L, 3);
        std::string mode = lua_tostring(L, 4);

        key = HelpFunctions::b64decode(key);
        iv = HelpFunctions::b64decode(iv);
        std::string n_mode = mode;
        std::transform(n_mode.begin(), n_mode.end(), n_mode.begin(), tolower);

        if (!HelpFunctions::crypt_translation_map.count(n_mode))
            luaL_argerrorL(L, 1, "algorithm doesn't exist");

        const auto ralgo = HelpFunctions::crypt_translation_map[n_mode];
        const bool isBlowfish = (ralgo == HelpFunctions::BF_CBC || ralgo == HelpFunctions::BF_CFB || ralgo == HelpFunctions::BF_OFB);

        if (isBlowfish || ralgo == HelpFunctions::AES_EAX || ralgo == HelpFunctions::AES_CFB || ralgo == HelpFunctions::AES_CTR || ralgo == HelpFunctions::AES_OFB)
            luaL_error(L, "this cipher mode requires cryptopp (stripped)");

        if (key.size() < 16) luaL_error(L, "invalid key length '%d' the minimum is '16'", (int)key.size());
        if (key.size() > 32) key.resize(32);
        if (iv.size() > HelpFunctions::REQUIRED_IV_LENGTH) iv.resize(HelpFunctions::REQUIRED_IV_LENGTH);
        if (iv.size() < HelpFunctions::REQUIRED_IV_LENGTH) luaL_error(L, "invalid iv length '%d' does not meet the requirement of '16'", (int)iv.size());

        std::string raw = HelpFunctions::b64decode(data);
        std::string decrypted;
        bool ok = false;
        switch (ralgo) {
        case HelpFunctions::AES_CBC: ok = HelpFunctions::aesDecryptCBC(raw, key, iv, decrypted); break;
        case HelpFunctions::AES_GCM: default: ok = HelpFunctions::aesDecryptGCM(raw, key, iv, decrypted); break;
        }
        if (!ok) luaL_error(L, "decryption failed");

        lua_pushlstring(L, decrypted.c_str(), decrypted.length());
        return 1;
    }

    int random(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TNUMBER);
        int size = lua_tointeger(L, 1);
        if (size <= 0) luaL_argerror(L, 1, "number must be > 0");
        if (static_cast<std::size_t>(size) > HelpFunctions::MAX_RANDOM_SIZE) luaL_argerror(L, 1, "requested size is too large");
        std::string output(size, '\0');
        HelpFunctions::generateRandomBytes(&output[0], size);
        lua_pushlstring(L, output.data(), output.size());
        return 1;
    }

    int hmac(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TSTRING);
        luaL_checktype(L, 2, LUA_TSTRING);
        std::string key = lua_tostring(L, 1);
        std::string data = lua_tostring(L, 2);
        std::string algorithm = lua_isstring(L, 3) ? lua_tostring(L, 3) : "SHA384";

        std::string n_algo = algorithm;
        std::transform(n_algo.begin(), n_algo.end(), n_algo.begin(), tolower);

        if (key.empty()) luaL_argerror(L, 1, "hmac key must not be empty");

        std::string result;
        if (n_algo == "sha256")       result = HelpFunctions::bcryptHmac(BCRYPT_SHA256_ALGORITHM, key, data);
        else if (n_algo == "sha1")    result = HelpFunctions::bcryptHmac(BCRYPT_SHA1_ALGORITHM, key, data);
        else if (n_algo == "sha512")  result = HelpFunctions::bcryptHmac(BCRYPT_SHA512_ALGORITHM, key, data);
        else                          result = HelpFunctions::bcryptHmac(BCRYPT_SHA384_ALGORITHM, key, data);

        lua_pushstring(L, result.c_str());
        return 1;
    }

    int getfunctionhash(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TFUNCTION);
        if (lua_iscfunction(L, 1))
            luaL_argerror(L, 1, "lua function expected");
        Closure* FunctionClosure = clvalue(luaA_toobject(L, 1));
        const std::vector<uint8_t> ProtoBytes = EnvUtils::getProtoBytes(FunctionClosure->l.p);
        std::string h = HelpFunctions::bcryptHash(BCRYPT_SHA384_ALGORITHM, std::string((const char*)ProtoBytes.data(), ProtoBytes.size()));
        lua_pushlstring(L, h.c_str(), h.length());
        return 1;
    }

    int getscripthash(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        std::string ud_t = luaL_typename(L, 1);
        if (ud_t != "Instance")
            luaL_typeerrorL(L, 1, "Instance");

        auto script = *reinterpret_cast<std::uintptr_t*>(lua_touserdata(L, 1));
        lua_getfield(L, 1, "ClassName");
        std::string_view class_name = std::string_view(lua_tolstring(L, -1, nullptr));
        lua_pop(L, 1);

        if (class_name == "LocalScript" || class_name == "Script" || class_name == "ModuleScript") {
            std::string rawData = TaskScheduler::RequestBytecode(script, false);
            if (rawData.empty()) {
                lua_getfield(L, 1, "Source");
                if (lua_isstring(L, -1)) {
                    size_t len = 0;
                    const char* src = lua_tolstring(L, -1, &len);
                    if (src && len > 0)
                        rawData.assign(src, len);
                }
                lua_pop(L, 1);
            }
            if (rawData.empty()) { lua_pushnil(L); return 1; }
            std::string digest = HelpFunctions::bcryptHash(BCRYPT_SHA384_ALGORITHM, rawData);
            lua_pushlstring(L, digest.c_str(), digest.size());
            return 1;
        }
        else {
            luaL_argerror(L, 1, "invalid script type");
        }
        return 0;
    }

    void Load(lua_State* L)
    {
        globals::RegisterGlobal(L, envobfuscate("base64_encode").decrypt().c_str(), base64encode);
        globals::RegisterGlobal(L, envobfuscate("base64_decode").decrypt().c_str(), base64decode);
        globals::RegisterGlobal(L, envobfuscate("base64encode").decrypt().c_str(), base64encode);
        globals::RegisterGlobal(L, envobfuscate("base64decode").decrypt().c_str(), base64decode);

        lua_newtable(L);
        globals::RegisterField(L, envobfuscate("encode").decrypt().c_str(), base64encode);
        globals::RegisterField(L, envobfuscate("decode").decrypt().c_str(), base64decode);
        lua_setfield(L, LUA_GLOBALSINDEX, envobfuscate("base64").decrypt().c_str());

        lua_newtable(L);
        globals::RegisterField(L, envobfuscate("base64encode").decrypt().c_str(), base64encode);
        globals::RegisterField(L, envobfuscate("base64_encode").decrypt().c_str(), base64encode);
        globals::RegisterField(L, envobfuscate("base64decode").decrypt().c_str(), base64decode);
        globals::RegisterField(L, envobfuscate("base64_decode").decrypt().c_str(), base64decode);

        lua_newtable(L);
        globals::RegisterField(L, envobfuscate("encode").decrypt().c_str(), base64encode);
        globals::RegisterField(L, envobfuscate("decode").decrypt().c_str(), base64decode);
        lua_setfield(L, -2, envobfuscate("base64").decrypt().c_str());

        globals::RegisterField(L, envobfuscate("encrypt").decrypt().c_str(), encrypt);
        globals::RegisterField(L, envobfuscate("decrypt").decrypt().c_str(), decrypt);
        globals::RegisterField(L, envobfuscate("generatebytes").decrypt().c_str(), generatebytes);
        globals::RegisterField(L, envobfuscate("generatekey").decrypt().c_str(), generatekey);
        globals::RegisterField(L, envobfuscate("hash").decrypt().c_str(), hash);
        globals::RegisterField(L, envobfuscate("random").decrypt().c_str(), random);
        globals::RegisterField(L, envobfuscate("hmac").decrypt().c_str(), hmac);
        lua_setfield(L, LUA_GLOBALSINDEX, envobfuscate("crypt").decrypt().c_str());

        globals::RegisterGlobal(L, envobfuscate("getfunctionhash").decrypt().c_str(), getfunctionhash);
        globals::RegisterGlobal(L, envobfuscate("getscripthash").decrypt().c_str(), getscripthash);
    }
}
