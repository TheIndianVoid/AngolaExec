#include <include.hpp>

namespace TaskScheduler
{
    uintptr_t GetDataModel() {
        __try
        {
            uintptr_t fake = *reinterpret_cast<uintptr_t*>(Offsets::DataModel::FakeDataModelPointer);
            if (!fake)
                return 0;
            return *reinterpret_cast<uintptr_t*>(fake + Offsets::DataModel::FakeDataModelToDataModel);
        }
        __except (MIST_CRASH_FILTER())
        {
            MIST_ERROR("crash reading datamodel; offsets are likely stale");
            return 0;
        }
    }

    uintptr_t GetScriptContext(uintptr_t dataModel) {
        if (!dataModel)
            return 0;
        __try
        {
            uintptr_t children = *reinterpret_cast<uintptr_t*>(dataModel + Offsets::DataModel::Children);
            if (!children)
                return 0;
            uintptr_t first = *reinterpret_cast<uintptr_t*>(children);
            if (!first)
                return 0;
            return *reinterpret_cast<uintptr_t*>(first + Offsets::DataModel::ScriptContext);
        }
        __except (MIST_CRASH_FILTER())
        {
            MIST_ERROR("crash reading scriptcontext from datamodel 0x%llX",
                static_cast<unsigned long long>(dataModel));
            return 0;
        }
    }

    lua_State* GetLuaStateForInstance(uintptr_t instance) {
        __try
        {
            *reinterpret_cast<BOOLEAN*>(instance + Offsets::ExtraSpace::RequireBypass) = TRUE;
            uintptr_t identity = 2;
            uintptr_t script = 0;
            return Roblox::GetLuaStateForInstance(instance, &identity, &script);
        }
        __except (MIST_CRASH_FILTER())
        {
            MIST_ERROR("crash resolving lua state for instance 0x%llX",
                static_cast<unsigned long long>(instance));
            return nullptr;
        }
    }

    lua_State* GetLuaState(uintptr_t scriptContext, uintptr_t identity, uintptr_t script) {
        return Roblox::GetLuaStateForInstance(scriptContext, &identity, &script);
    }

    void SetProtoCapabilities(Proto* proto, uintptr_t* capabilities) {
        if (!proto)
            return;

        std::vector<Proto*> pending{ proto };
        while (!pending.empty())
        {
            Proto* current = pending.back();
            pending.pop_back();

            current->userdata = capabilities;
            if (current->sizep < 0 || current->sizep > 100000 || (!current->p && current->sizep != 0))
                continue;

            for (int index = 0; index < current->sizep; ++index)
                if (current->p[index])
                    pending.push_back(current->p[index]);
        }
    }

    void SetThreadCapabilities(lua_State* luaState, int level, uintptr_t capabilities) {
        if (!luaState || !luaState->userdata)
            return;

        luaState->userdata->identity = level;
        luaState->userdata->capabilities = capabilities;
    }

    bool IsOurThread(lua_State* L)
    {
        if (!L || !L->userdata || !L->userdata->script.expired())
            return false;

        if (L == globals::thread)
            return true;

        const uintptr_t caps = L->userdata->capabilities;
        return caps == maxCaps || (caps & 0x3FFFFFFFFFFF00ULL) == 0x3FFFFFFFFFFF00ULL;
    }

    void SetIdentity(lua_State* l, int lvl) {
        const int64_t NewCapabilities = Roblox::GetCapabilities(&lvl) | 0x3FFFFFFFFFFF00i64;
        l->userdata->identity = lvl;
        l->userdata->capabilities = NewCapabilities;
        std::uintptr_t identity_struct = Roblox::GetIdentity();
        if (!identity_struct)
            return;
        *reinterpret_cast<std::int32_t*>(identity_struct) = lvl;
        *reinterpret_cast<std::uintptr_t*>(identity_struct + 0x28) = NewCapabilities;
    }

    namespace detail
    {
        constexpr std::size_t kBytecodeSizeLimit = 64u * 1024u * 1024u;
        constexpr std::size_t kContainerHeaderSize = 8u;
        constexpr char kContainerSignature[4] = { 'R', 'S', 'B', '1' };
        constexpr std::uint64_t kContainerPlainMarker = 0xE009325B4A107A52ull;
        constexpr std::uint32_t kContainerFrameMagic = 0xFD2FB528u;
        constexpr std::uint32_t kContainerHashSeed = 42u;
        constexpr std::uint8_t kContainerHashStep = 41u;
        constexpr std::uint8_t kBytecodeVersionCeiling = 31u;

        bool CheckMemory(std::uintptr_t address)
        {
            if (address < 0x10000 || address > 0x7FFFFFFFFFFFULL)
                return false;

            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<const void*>(address), &mbi, sizeof(mbi)) == 0)
                return false;

            return !(mbi.Protect & PAGE_NOACCESS) && mbi.State == MEM_COMMIT;
        }

        bool ReadRaw(std::uintptr_t address, void* buffer, std::size_t size)
        {
            if (size == 0 || !CheckMemory(address) || !CheckMemory(address + size - 1))
                return false;

            __try
            {
                std::memcpy(buffer, reinterpret_cast<const void*>(address), size);
                return true;
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                return false;
            }
        }

        struct NativeString
        {
            union
            {
                char buffer[16];
                char* data;
            };
            std::size_t size;
            std::size_t capacity;
        };

        bool ReadStdString(std::uintptr_t address, std::string& out)
        {
            out.clear();
            NativeString value{};
            if (!ReadRaw(address, &value, sizeof(value)))
                return false;

            if (value.size <= kContainerHeaderSize || value.size > value.capacity || value.capacity > kBytecodeSizeLimit)
                return false;

            if (value.capacity < sizeof(value.buffer))
            {
                out.assign(value.buffer, value.size);
                return true;
            }

            out.resize(value.size);
            if (!ReadRaw(reinterpret_cast<std::uintptr_t>(value.data), out.data(), value.size))
            {
                out.clear();
                return false;
            }
            return true;
        }

        bool LooksLikeBytecode(const std::string& bytecode)
        {
            if (bytecode.size() < 4)
                return false;
            const std::uint8_t version = static_cast<std::uint8_t>(bytecode.front());
            return version >= 3 && version <= kBytecodeVersionCeiling;
        }

        bool DecodeContainer(const std::string& source, std::string& out)
        {
            out.clear();
            if (source.size() <= kContainerHeaderSize)
                return false;

            std::vector<std::uint8_t> data(source.begin(), source.end());
            std::uint64_t marker = 0;
            std::memcpy(&marker, data.data(), sizeof(marker));

            if (marker == kContainerPlainMarker)
            {
                std::memcpy(data.data(), kContainerSignature, sizeof(kContainerSignature));
                std::memset(data.data() + sizeof(kContainerSignature), 0, sizeof(std::uint32_t));
            }
            else
            {
                std::uint8_t key[4]{};
                for (std::size_t i = 0; i < sizeof(key); ++i)
                {
                    const std::uint8_t masked = static_cast<std::uint8_t>(data[i] ^ kContainerSignature[i]);
                    key[i] = static_cast<std::uint8_t>(masked - static_cast<std::uint8_t>(i * kContainerHashStep));
                }

                for (std::size_t i = 0; i < data.size(); ++i)
                    data[i] ^= static_cast<std::uint8_t>(key[i % sizeof(key)] + static_cast<std::uint8_t>(i * kContainerHashStep));

                std::uint32_t expectedHash = 0;
                std::memcpy(&expectedHash, key, sizeof(expectedHash));
                if (XXH32(data.data(), data.size(), kContainerHashSeed) != expectedHash)
                    return false;
            }

            std::uint32_t decodedSize = 0;
            std::memcpy(&decodedSize, data.data() + sizeof(kContainerSignature), sizeof(decodedSize));
            if (decodedSize == 0)
            {
                out.assign(reinterpret_cast<const char*>(data.data()) + kContainerHeaderSize, data.size() - kContainerHeaderSize);
                return !out.empty();
            }

            if (decodedSize > kBytecodeSizeLimit || data.size() - kContainerHeaderSize <= sizeof(std::uint32_t))
                return false;

            std::uint32_t frameMagic = 0;
            std::memcpy(&frameMagic, data.data() + kContainerHeaderSize, sizeof(frameMagic));
            if (frameMagic != kContainerFrameMagic)
                return false;

            out.resize(decodedSize);
            const std::size_t written = ZSTD_decompress(out.data(), out.size(), data.data() + kContainerHeaderSize, data.size() - kContainerHeaderSize);
            if (ZSTD_isError(written) || written != decodedSize)
            {
                out.clear();
                return false;
            }
            return true;
        }

        bool ReadContainer(std::uintptr_t address, std::string& out, std::string* outEncoded)
        {
            std::string encoded;
            if (ReadStdString(address + Offsets::Instance::ClassDescriptor, encoded) && DecodeContainer(encoded, out) && LooksLikeBytecode(out))
            {
                if (outEncoded) *outEncoded = std::move(encoded);
                return true;
            }
            if (ReadStdString(address, encoded) && DecodeContainer(encoded, out) && LooksLikeBytecode(out))
            {
                if (outEncoded) *outEncoded = std::move(encoded);
                return true;
            }
            out.clear();
            return false;
        }

        bool ReadBytecodeAt(std::uintptr_t field, std::string& out, std::string* outEncoded)
        {
            std::uintptr_t container = 0;
            if (ReadRaw(field, &container, sizeof(container)) && CheckMemory(container) && ReadContainer(container, out, outEncoded))
                return true;
            return ReadContainer(field, out, outEncoded);
        }
    }

    std::string DecompressBytecode(const std::string& bytecode)
    {
        std::string out;
        if (detail::DecodeContainer(bytecode, out))
            return out;
        return "";
    }

    std::string RequestBytecode(uintptr_t scriptPointer, bool returnCompressed)
    {
        if (!detail::CheckMemory(scriptPointer))
            return "";

        std::uintptr_t classDesc = 0;
        if (!detail::ReadRaw(scriptPointer + Offsets::Instance::ClassDescriptor, &classDesc, sizeof(classDesc)) || !detail::CheckMemory(classDesc))
            return "";

        const char* className = nullptr;
        detail::ReadRaw(classDesc + Offsets::Instance::ClassName, &className, sizeof(className));
        if (!detail::CheckMemory(reinterpret_cast<std::uintptr_t>(className)))
            return "";

        char nameBuf[64]{};
        if (!detail::ReadRaw(reinterpret_cast<std::uintptr_t>(className), nameBuf, sizeof(nameBuf) - 1))
            return "";

        bool isModule = (std::strcmp(nameBuf, "ModuleScript") == 0);
        bool isLocalOrScript = (std::strcmp(nameBuf, "LocalScript") == 0 || std::strcmp(nameBuf, "Script") == 0);
        if (!isModule && !isLocalOrScript)
            return "";

        const std::uintptr_t field = scriptPointer + (isModule ? Offsets::Scripts::ModuleScriptByteCode : Offsets::Scripts::LocalScriptByteCode);
        std::string decoded;
        std::string encoded;
        if (!detail::ReadBytecodeAt(field, decoded, &encoded))
            return "";

        return returnCompressed ? encoded : decoded;
    }

    float GetFpsCap()
    {
        uintptr_t taskScheduler = *reinterpret_cast<uintptr_t*>(Offsets::TaskSchedulerPointer);
        if (!taskScheduler) return 0;

        return float(1.0 / *reinterpret_cast<double*>(taskScheduler + Offsets::MaxFPS));
    }

    void SetFpsCap(float NewFpsCap)
    {
        uintptr_t taskScheduler = *reinterpret_cast<uintptr_t*>(Offsets::TaskSchedulerPointer);
        if (!taskScheduler) return;

        *reinterpret_cast<double*>(taskScheduler + Offsets::MaxFPS) = double(1.0 / NewFpsCap);
    }
}