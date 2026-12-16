#pragma once

#include <include.hpp>

namespace Reflection
{
    struct CallbackRecord
    {
        int FunctionRef = LUA_NOREF;
        uint64_t Generation = 0;
    };

    inline std::unordered_map<uintptr_t, std::unordered_map<uintptr_t, bool>> scriptable_overrides;
    inline std::unordered_map<uintptr_t, std::unordered_map<std::string, CallbackRecord>> callback_values;

    inline bool can_read(uintptr_t address, size_t size = sizeof(uintptr_t)) noexcept
    {
        if (address < 0x10000)
            return false;

        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<const void*>(address), &mbi, sizeof(mbi)) == 0)
            return false;

        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
            return false;

        const uintptr_t regionEnd = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        return address + size >= address && address + size <= regionEnd;
    }

    inline uintptr_t seh_read_ptr(uintptr_t addr) noexcept
    {
        if (!can_read(addr, sizeof(uintptr_t)))
            return 0;
        __try
        {
            return *reinterpret_cast<const uintptr_t*>(addr);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return 0;
        }
    }

    inline uint32_t seh_read_u32(uintptr_t addr) noexcept
    {
        if (!can_read(addr, sizeof(uint32_t)))
            return 0;
        __try
        {
            return *reinterpret_cast<const uint32_t*>(addr);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return 0;
        }
    }

    inline bool seh_write_u32(uintptr_t addr, uint32_t val) noexcept
    {
        if (!can_read(addr, sizeof(uint32_t)))
            return false;
        __try
        {
            *reinterpret_cast<uint32_t*>(addr) = val;
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    template <typename T>
    inline bool read_value(std::uintptr_t address, T& result) noexcept
    {
        static_assert(std::is_trivially_copyable_v<T>);
        if (!address || !can_read(address, sizeof(T)))
            return false;
        __try
        {
            std::memcpy(&result, reinterpret_cast<const void*>(address), sizeof(T));
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    inline const char* get_property_name(uintptr_t prop) noexcept
    {
        if (!prop)
            return nullptr;

        if (can_read(prop + 0x8, sizeof(uintptr_t)))
        {
            const uintptr_t namePtr = seh_read_ptr(prop + 0x8);
            if (namePtr && can_read(namePtr, 1))
            {
                const char* str = reinterpret_cast<const char*>(namePtr);
                if (str[0] >= 0x20 && str[0] <= 0x7E)
                    return str;
            }

            if (can_read(prop + 0x8, 1))
            {
                const char* inlined = reinterpret_cast<const char*>(prop + 0x8);
                if (inlined[0] >= 0x20 && inlined[0] <= 0x7E)
                    return inlined;
            }
        }

        if (can_read(prop + Offsets::Instance::Name, sizeof(uintptr_t)))
        {
            const uintptr_t namePtr = seh_read_ptr(prop + Offsets::Instance::Name);
            if (namePtr && can_read(namePtr, 1))
            {
                const char* str = reinterpret_cast<const char*>(namePtr);
                if (str[0] >= 0x20 && str[0] <= 0x7E)
                    return str;
            }
        }

        return nullptr;
    }

    inline uintptr_t get_instance_prop_by_name(uintptr_t instance, const char* propName)
    {
        if (!instance || !propName || !can_read(instance + Offsets::Instance::ClassDescriptor, sizeof(uintptr_t)))
            return 0;

        const uintptr_t classDescriptor = seh_read_ptr(instance + Offsets::Instance::ClassDescriptor);
        if (!classDescriptor)
            return 0;

        uintptr_t super = classDescriptor;
        std::unordered_set<uintptr_t> visited;

        while (super && !visited.contains(super))
        {
            visited.insert(super);

            if (can_read(super + Offsets::Instance::PropertiesLegacy, sizeof(uintptr_t) * 2))
            {
                const uintptr_t start = seh_read_ptr(super + Offsets::Instance::PropertiesLegacy);
                const uintptr_t end = seh_read_ptr(super + Offsets::Instance::PropertiesLegacy + 0x8);

                if (start && end && end >= start && (end - start) <= 4096 * sizeof(uintptr_t))
                {
                    for (uintptr_t cur = start; cur < end; cur += sizeof(uintptr_t))
                    {
                        const uintptr_t prop = seh_read_ptr(cur);
                        if (!prop)
                            continue;
                        const char* name = get_property_name(prop);
                        if (name && std::strcmp(name, propName) == 0)
                            return prop;
                    }
                }
                else if (start)
                {
                    for (uint32_t i = 0; i < 512; ++i)
                    {
                        const uintptr_t entry = start + (i * 0x10);
                        if (!can_read(entry, sizeof(uintptr_t)))
                            break;
                        const uintptr_t prop = seh_read_ptr(entry);
                        if (!prop)
                            continue;
                        const char* name = get_property_name(prop);
                        if (name && std::strcmp(name, propName) == 0)
                            return prop;
                    }
                }
            }

            if (!can_read(super + 0x8, sizeof(uintptr_t)))
                break;
            const uintptr_t parent = seh_read_ptr(super + 0x8);
            if (!parent || parent == super)
                break;
            super = parent;
        }

        return 0;
    }

    inline void collect_class_properties(std::uintptr_t classDescriptor, std::vector<uintptr_t>& props)
    {
        constexpr std::uintptr_t PropertyTableOffset = Offsets::ClassDescriptor::PropertyMapOffset + 0x20;
        constexpr std::uintptr_t BucketMaskOffset = Offsets::ClassDescriptor::BucketMask;
        constexpr std::uintptr_t PropertyEntrySize = 0x10;

        std::uintptr_t propertyTable = 0;
        std::uint32_t bucketMask = 0;
        if (!read_value(classDescriptor + PropertyTableOffset, propertyTable) || !propertyTable)
            return;
        if (!read_value(classDescriptor + BucketMaskOffset, bucketMask) || bucketMask == 0xFFFFFFFFu)
            return;

        const std::uint32_t slots = bucketMask + 1;
        if (slots > 8192)
            return;

        for (std::uint32_t i = 0; i < slots; ++i)
        {
            std::uintptr_t descriptor = 0;
            if (!read_value(propertyTable + static_cast<std::uintptr_t>(i) * PropertyEntrySize, descriptor) || !descriptor)
                continue;
            if (can_read(descriptor + Offsets::Instance::PropertyDescriptorBitFlags, sizeof(uint32_t)) &&
                get_property_name(descriptor))
            {
                props.push_back(descriptor);
            }
        }
    }

    inline std::vector<uintptr_t> get_all_properties_for_instance(uintptr_t instance)
    {
        std::vector<uintptr_t> props;
        if (!instance || !can_read(instance + Offsets::Instance::ClassDescriptor, sizeof(uintptr_t)))
            return props;

        const uintptr_t classDescriptor = seh_read_ptr(instance + Offsets::Instance::ClassDescriptor);
        if (!classDescriptor)
            return props;

        collect_class_properties(classDescriptor, props);
        if (!props.empty())
            return props;

        uintptr_t super = classDescriptor;
        std::unordered_set<uintptr_t> visited;
        while (super && !visited.contains(super))
        {
            visited.insert(super);
            if (can_read(super + Offsets::Instance::PropertiesLegacy, sizeof(uintptr_t) * 2))
            {
                const uintptr_t start = seh_read_ptr(super + Offsets::Instance::PropertiesLegacy);
                const uintptr_t end = seh_read_ptr(super + Offsets::Instance::PropertiesLegacy + 0x8);
                if (start && end && end >= start && (end - start) <= 4096 * sizeof(uintptr_t))
                {
                    for (uintptr_t cur = start; cur < end; cur += sizeof(uintptr_t))
                    {
                        const uintptr_t prop = seh_read_ptr(cur);
                        if (prop && can_read(prop + Offsets::Instance::PropertyDescriptorBitFlags, sizeof(uint32_t)))
                            props.push_back(prop);
                    }
                }
            }
            if (!can_read(super + 0x8, sizeof(uintptr_t)))
                break;
            const uintptr_t parent = seh_read_ptr(super + 0x8);
            if (!parent || parent == super)
                break;
            super = parent;
        }
        return props;
    }

    inline void ResetLibraryState()
    {
        scriptable_overrides.clear();
        callback_values.clear();
    }

    inline void TrackCallbackValue(lua_State* L, int instanceIndex, int propertyIndex, int valueIndex)
    {
        if (!L || !lua_isuserdata(L, instanceIndex) || !lua_isstring(L, propertyIndex) || !lua_isfunction(L, valueIndex))
            return;

        uintptr_t instance = 0;
        void* userdata = lua_touserdata(L, instanceIndex);
        if (!userdata || !can_read(reinterpret_cast<uintptr_t>(userdata)) ||
            !(instance = *reinterpret_cast<uintptr_t*>(userdata)))
            return;

        const char* property = lua_tostring(L, propertyIndex);
        if (!property || !property[0])
            return;

        lua_pushvalue(L, valueIndex);
        const int functionRef = lua_ref(L, -1);
        lua_pop(L, 1);
        callback_values[instance][property] = { functionRef, globals::generation.load() };
    }

    inline void ClearTrackedCallback(lua_State* L, int instanceIndex, int propertyIndex)
    {
        if (!L || !lua_isuserdata(L, instanceIndex) || !lua_isstring(L, propertyIndex))
            return;

        uintptr_t instance = 0;
        void* userdata = lua_touserdata(L, instanceIndex);
        if (!userdata || !can_read(reinterpret_cast<uintptr_t>(userdata)) ||
            !(instance = *reinterpret_cast<uintptr_t*>(userdata)))
            return;

        const char* property = lua_tostring(L, propertyIndex);
        if (!property || !property[0])
            return;

        auto instanceIt = callback_values.find(instance);
        if (instanceIt == callback_values.end())
            return;
        instanceIt->second.erase(property);
        if (instanceIt->second.empty())
            callback_values.erase(instanceIt);
    }

    inline bool resolve_property(lua_State* L, std::uintptr_t& out_instance, std::uintptr_t& out_prop)
    {
        constexpr std::uintptr_t ClassDescriptorOffset = Offsets::Instance::ClassDescriptor;
        constexpr std::uintptr_t PropertyMapOffset = Offsets::ClassDescriptor::PropertyMapOffset;
        constexpr std::uintptr_t BucketIndicesOffset = PropertyMapOffset + 0x18;
        constexpr std::uintptr_t PropertyTableOffset = PropertyMapOffset + 0x20;
        constexpr std::uintptr_t BucketMaskOffset = Offsets::ClassDescriptor::BucketMask;
        constexpr std::uintptr_t PropertyEntrySize = 0x10;

        out_instance = 0;
        out_prop = 0;

        if (!lua_isuserdata(L, 1))
            return false;

        void* userdata = lua_touserdata(L, 1);
        if (!userdata || !can_read(reinterpret_cast<std::uintptr_t>(userdata), sizeof(std::uintptr_t)))
            return false;

        if (!read_value(reinterpret_cast<std::uintptr_t>(userdata), out_instance) || !out_instance)
            return false;

        const char* propertyName = lua_tostring(L, 2);
        if (!propertyName || propertyName[0] == '\0')
            return false;

        std::uintptr_t classDescriptor = 0;
        if (read_value(out_instance + ClassDescriptorOffset, classDescriptor) && classDescriptor)
        {
            __try
            {
                const std::uintptr_t nameKey = Roblox::InternName(propertyName);
                if (nameKey)
                {
                    uint32_t mapMask = 0, mapShift = 0;
                    uintptr_t mapIndices = 0, mapTable = 0;
                    const bool mapSane =
                        read_value(classDescriptor + BucketMaskOffset, mapMask) && mapMask != 0xFFFFFFFFu &&
                        mapMask < 0x4000 && read_value(classDescriptor + PropertyMapOffset + 0xC, mapShift) &&
                        mapShift <= 16 && read_value(classDescriptor + BucketIndicesOffset, mapIndices) && mapIndices &&
                        can_read(mapIndices, sizeof(uint32_t)) &&
                        read_value(classDescriptor + PropertyTableOffset, mapTable) && mapTable &&
                        can_read(mapTable, PropertyEntrySize);

                    if (mapSane)
                    {
                        LookupResult lookup{};
                        Roblox::FindBucket(classDescriptor + PropertyMapOffset, &lookup, &nameKey, 0);
                        if (!lookup.missing)
                        {
                            std::uintptr_t bucketIndices = 0;
                            std::uintptr_t propertyTable = 0;
                            std::uint32_t bucketMask = 0;

                            if (read_value(classDescriptor + BucketIndicesOffset, bucketIndices) && bucketIndices &&
                                read_value(classDescriptor + PropertyTableOffset, propertyTable) && propertyTable &&
                                read_value(classDescriptor + BucketMaskOffset, bucketMask))
                            {
                                std::uint32_t mappedIndex = 0;
                                if (read_value(bucketIndices +
                                                   static_cast<std::uintptr_t>(lookup.index) * sizeof(std::uint32_t),
                                               mappedIndex))
                                {
                                    const std::uint32_t propertyIndex = bucketMask & mappedIndex;
                                    const std::uintptr_t entry =
                                        propertyTable + static_cast<std::uintptr_t>(propertyIndex) * PropertyEntrySize;

                                    std::uintptr_t propertyDescriptor = 0;
                                    if (read_value(entry, propertyDescriptor) && propertyDescriptor &&
                                        can_read(propertyDescriptor + Offsets::Instance::PropertyDescriptorBitFlags,
                                                 sizeof(uint32_t)))
                                    {
                                        out_prop = propertyDescriptor;
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
            }
        }

        out_prop = get_instance_prop_by_name(out_instance, propertyName);
        return (out_prop != 0);
    }

    inline bool read_scriptable_flag(uintptr_t prop) noexcept
    {
        if (!can_read(prop + Offsets::Instance::PropertyDescriptorBitFlags, sizeof(uint32_t)))
            return false;
        return (seh_read_u32(prop + Offsets::Instance::PropertyDescriptorBitFlags) & Offsets::Instance::ScriptableMask) != 0;
    }

    inline int get_property_type(uintptr_t prop) noexcept
    {
        const uintptr_t ttype = seh_read_ptr(prop + Offsets::Instance::PropertyTypeInfo);
        if (!ttype || !can_read(ttype + Offsets::Instance::TypeInfoNum, sizeof(int)))
            return -1;
        int type = -1;
        read_value(ttype + Offsets::Instance::TypeInfoNum, type);
        return type;
    }

    inline uintptr_t get_property_getter(uintptr_t prop) noexcept
    {
        const uintptr_t get_set_impl = seh_read_ptr(prop + Offsets::Instance::PropertyGetSet);
        if (!get_set_impl || !can_read(get_set_impl, sizeof(uintptr_t)))
            return 0;
        const uintptr_t get_set_vft = seh_read_ptr(get_set_impl);
        if (!get_set_vft || !can_read(get_set_vft + Offsets::Instance::GetSetVftGetter, sizeof(uintptr_t)))
            return 0;
        return seh_read_ptr(get_set_vft + Offsets::Instance::GetSetVftGetter);
    }

    struct RawRbxString
    {
        union
        {
            char buf[16];
            char* ptr;
        };
        size_t size;
        size_t cap;
    };

    inline void free_rbx_string(RawRbxString& raw) noexcept
    {
        if (raw.cap < 16 || !raw.ptr)
            return;

        void* allocPtr = raw.ptr;
        const size_t bytes = raw.cap + 1;
        if (bytes >= 0x1000)
        {
            uintptr_t basePtr = 0;
            if (!read_value(reinterpret_cast<uintptr_t>(raw.ptr) - sizeof(uintptr_t), basePtr) || !basePtr)
                return;
            allocPtr = reinterpret_cast<void*>(basePtr);
        }

        using DeleteFn = void(__fastcall*)(void*);
        __try
        {
            reinterpret_cast<DeleteFn>(Offsets::ClassDescriptor::OperatorDelete)(allocPtr);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
        }
    }

    inline bool call_string_getter_seh(uintptr_t getter_addr, void* getset, void* inst, std::string* output)
    {
        using Fn = void(__fastcall*)(void*, void*, void*);
        if (!output)
            return false;

        output->clear();
        RawRbxString raw{};
        raw.cap = 15;

        __try
        {
            reinterpret_cast<Fn>(getter_addr)(getset, &raw, inst);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }

        constexpr size_t MaximumLength = 64ull * 1024ull * 1024ull;
        bool ok = false;
        if (raw.size <= MaximumLength && raw.cap >= raw.size)
        {
            if (raw.size == 0)
            {
                ok = true;
            }
            else
            {
                const char* data = (raw.cap >= 16) ? raw.ptr : raw.buf;
                if (data && can_read(reinterpret_cast<uintptr_t>(data), raw.size))
                {
                    output->assign(data, raw.size);
                    ok = true;
                }
            }
        }

        free_rbx_string(raw);
        return ok;
    }

    inline bool call_content_getter_seh(uintptr_t getterAddress, void* getset, void* instance, std::string& out)
    {
        using GetterFn = void(__fastcall*)(void*, uintptr_t*, void*);
        out.clear();
        uintptr_t sharedStringBuf[4]{};

        __try
        {
            reinterpret_cast<GetterFn>(getterAddress)(getset, sharedStringBuf, instance);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }

        const uintptr_t sharedString = sharedStringBuf[0];
        if (!sharedString || !can_read(sharedString + 0x38))
            return false;

        constexpr size_t MaximumLength = 64ull * 1024ull * 1024ull;
        size_t length = 0, capacity = 0;
        if (!read_value(sharedString + 0x28, length) || !read_value(sharedString + 0x30, capacity))
            return false;
        if (length > MaximumLength)
            return false;
        if (length == 0)
            return true;

        uintptr_t dataAddress = sharedString + 0x18;
        if (capacity > 0xF)
        {
            if (!read_value(sharedString + 0x18, dataAddress) || !dataAddress)
                return false;
        }

        if (dataAddress > UINTPTR_MAX - (length - 1) || !can_read(dataAddress, length))
            return false;

        out.assign(reinterpret_cast<const char*>(dataAddress), length);
        return true;
    }

    inline bool push_property_value_direct_impl(lua_State* L, void* getset, void* inst, uintptr_t getter_addr, int prop_type)
    {
        __try
        {
            switch (prop_type)
            {
            case 1:
            {
                using Fn = bool(__fastcall*)(void*, void*);
                lua_pushboolean(L, reinterpret_cast<Fn>(getter_addr)(getset, inst) ? 1 : 0);
                return true;
            }
            case 2:
            {
                using Fn = int(__fastcall*)(void*, void*);
                lua_pushinteger(L, reinterpret_cast<Fn>(getter_addr)(getset, inst));
                return true;
            }
            case 4:
            {
                using Fn = float(__fastcall*)(void*, void*);
                lua_pushnumber(L, reinterpret_cast<Fn>(getter_addr)(getset, inst));
                return true;
            }
            case 5:
            {
                using Fn = double(__fastcall*)(void*, void*);
                lua_pushnumber(L, reinterpret_cast<Fn>(getter_addr)(getset, inst));
                return true;
            }
            case 29:
            {
                using Fn = void(__fastcall*)(void*, void*, void*);
                uint64_t tmp[4]{};
                reinterpret_cast<Fn>(getter_addr)(getset, tmp, inst);
                lua_pushinteger(L, static_cast<int>(static_cast<uint32_t>(tmp[0])));
                return true;
            }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
        }
        return false;
    }

    inline bool call_color3uint8_getter_seh(uintptr_t getter_addr, void* getset, void* inst, uint8_t rgb[4]) noexcept
    {
        using Fn = void(__fastcall*)(void*, void*, void*);
        __try
        {
            reinterpret_cast<Fn>(getter_addr)(getset, rgb, inst);
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    inline bool push_property_value_direct(lua_State* L, uintptr_t instance, uintptr_t prop_desc)
    {
        const uintptr_t getter_addr = get_property_getter(prop_desc);
        if (!getter_addr)
            return false;

        const int prop_type = get_property_type(prop_desc);
        if (prop_type < 0)
            return false;

        const uintptr_t get_set_impl = seh_read_ptr(prop_desc + Offsets::Instance::PropertyGetSet);
        if (!get_set_impl || !can_read(get_set_impl, sizeof(uintptr_t)))
            return false;

        void* getset = reinterpret_cast<void*>(get_set_impl);
        void* inst = reinterpret_cast<void*>(instance);

        if (prop_type == 6 || prop_type == 30)
        {
            std::string str_result;
            if (!call_string_getter_seh(getter_addr, getset, inst, &str_result))
                return false;
            lua_pushlstring(L, str_result.data(), str_result.size());
            return true;
        }

        if (prop_type == 63)
        {
            std::string strResult;
            if (!call_content_getter_seh(getter_addr, getset, inst, strResult))
                return false;
            lua_pushlstring(L, strResult.data(), strResult.size());
            return true;
        }

        if (prop_type == 18)
        {
            uint8_t rgb[4]{};
            if (!call_color3uint8_getter_seh(getter_addr, getset, inst, rgb))
                return false;

            lua_getglobal(L, "Color3");
            lua_getfield(L, -1, "fromRGB");
            lua_pushinteger(L, rgb[0]);
            lua_pushinteger(L, rgb[1]);
            lua_pushinteger(L, rgb[2]);
            if (lua_pcall(L, 3, 1, 0) != LUA_OK)
            {
                lua_pop(L, 2);
                return false;
            }
            lua_remove(L, -2);
            return true;
        }

        return push_property_value_direct_impl(L, getset, inst, getter_addr, prop_type);
    }

    struct ScopedScriptable
    {
        uintptr_t Descriptor = 0;
        uint32_t OriginalFlags = 0;
        bool Applied = false;
        uintptr_t TypeAddress = 0;
        int OriginalType = -1;
        bool TypeChanged = false;

        ScopedScriptable(lua_State* L, int udIndex, const char* propName) noexcept
        {
            if (scriptable_overrides.empty() || !L || !lua_isuserdata(L, udIndex) || !propName || !propName[0])
                return;
            if (lua_objlen(L, udIndex) < sizeof(uintptr_t))
                return;

            const uintptr_t fastInst = seh_read_ptr(reinterpret_cast<uintptr_t>(lua_touserdata(L, udIndex)));
            if (!fastInst)
                return;

            auto instIt = scriptable_overrides.find(fastInst);
            if (instIt == scriptable_overrides.end() || instIt->second.empty())
                return;

            uintptr_t inst = 0, prop = 0;
            if (udIndex == 1 && lua_isstring(L, 2))
            {
                if (!resolve_property(L, inst, prop) || !inst || !prop)
                    return;
            }
            else
            {
                inst = fastInst;
                prop = get_instance_prop_by_name(inst, propName);
                if (!prop)
                    return;
            }

            if (inst != fastInst)
            {
                instIt = scriptable_overrides.find(inst);
                if (instIt == scriptable_overrides.end())
                    return;
            }

            const auto propIt = instIt->second.find(prop);
            if (propIt == instIt->second.end())
                return;

            const uintptr_t flagsAddr = prop + Offsets::Instance::PropertyDescriptorBitFlags;
            if (!can_read(flagsAddr, sizeof(uint32_t)))
                return;

            const uint32_t flags = seh_read_u32(flagsAddr);
            const uint32_t wanted = propIt->second ? (flags | 0x10u) : (flags & ~0x10u);
            if (wanted == flags || !seh_write_u32(flagsAddr, wanted))
                return;

            Descriptor = prop;
            OriginalFlags = flags;
            Applied = true;

            if (propIt->second)
            {
                const uintptr_t typeDescriptor = seh_read_ptr(prop + Offsets::Instance::PropertyTypeInfo);
                if (typeDescriptor && can_read(typeDescriptor + Offsets::Instance::TypeInfoNum, sizeof(int)))
                {
                    const uintptr_t typeAddr = typeDescriptor + Offsets::Instance::TypeInfoNum;
                    int origType = -1;
                    if (read_value(typeAddr, origType) && (origType == 30 || origType == 63))
                    {
                        __try
                        {
                            *reinterpret_cast<int*>(typeAddr) = 6;
                            TypeAddress = typeAddr;
                            OriginalType = origType;
                            TypeChanged = true;
                        }
                        __except (EXCEPTION_EXECUTE_HANDLER)
                        {
                        }
                    }
                }
            }
        }

        ~ScopedScriptable() noexcept
        {
            if (TypeChanged && TypeAddress)
            {
                __try
                {
                    *reinterpret_cast<int*>(TypeAddress) = OriginalType;
                }
                __except (EXCEPTION_EXECUTE_HANDLER)
                {
                }
            }
            if (Applied)
                seh_write_u32(Descriptor + Offsets::Instance::PropertyDescriptorBitFlags, OriginalFlags);
        }

        ScopedScriptable(const ScopedScriptable&) = delete;
        ScopedScriptable& operator=(const ScopedScriptable&) = delete;
    };

    inline bool try_push_overridden_property(lua_State* L, int udIndex, const char* propName)
    {
        if (scriptable_overrides.empty() || !L || !lua_isuserdata(L, udIndex) || !propName || !propName[0])
            return false;
        if (lua_objlen(L, udIndex) < sizeof(uintptr_t))
            return false;

        const uintptr_t fastInst = seh_read_ptr(reinterpret_cast<uintptr_t>(lua_touserdata(L, udIndex)));
        if (!fastInst)
            return false;

        auto instIt = scriptable_overrides.find(fastInst);
        if (instIt == scriptable_overrides.end() || instIt->second.empty())
            return false;

        uintptr_t inst = 0, prop = 0;
        if (udIndex == 1 && lua_isstring(L, 2))
        {
            if (!resolve_property(L, inst, prop) || !inst || !prop)
                return false;
        }
        else
        {
            inst = fastInst;
            prop = get_instance_prop_by_name(inst, propName);
            if (!prop)
                return false;
        }

        if (inst != fastInst)
        {
            instIt = scriptable_overrides.find(inst);
            if (instIt == scriptable_overrides.end())
                return false;
        }

        const auto propIt = instIt->second.find(prop);
        if (propIt == instIt->second.end() || !propIt->second)
            return false;

        const int propType = get_property_type(prop);
        if (propType == 30 || propType == 63)
            return push_property_value_direct(L, inst, prop);

        return false;
    }

    inline int protected_getfield(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        const char* property = luaL_checkstring(L, 2);
        lua_getfield(L, 1, property);
        return 1;
    }

    inline int protected_setfield(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        const char* property = luaL_checkstring(L, 2);
        lua_pushvalue(L, 3);
        lua_setfield(L, 1, property);
        return 0;
    }

    inline bool set_property_value(lua_State* L, int instanceIndex, int propertyIndex, int valueIndex)
    {
        instanceIndex = lua_absindex(L, instanceIndex);
        propertyIndex = lua_absindex(L, propertyIndex);
        valueIndex = lua_absindex(L, valueIndex);
        const int top = lua_gettop(L);

        lua_pushcfunction(L, protected_setfield, "sethiddenproperty_set");
        lua_pushvalue(L, instanceIndex);
        lua_pushvalue(L, propertyIndex);
        lua_pushvalue(L, valueIndex);

        if (lua_pcall(L, 3, 0, 0) != LUA_OK)
        {
            lua_settop(L, top);
            return false;
        }

        lua_settop(L, top);
        return true;
    }

    inline int isscriptable(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        luaL_checktype(L, 2, LUA_TSTRING);

        uintptr_t inst = 0, prop = 0;
        if (!resolve_property(L, inst, prop) || !prop)
        {
            lua_pushboolean(L, false);
            return 1;
        }

        if (const auto instIt = scriptable_overrides.find(inst); instIt != scriptable_overrides.end())
        {
            if (const auto propIt = instIt->second.find(prop); propIt != instIt->second.end())
            {
                lua_pushboolean(L, propIt->second);
                return 1;
            }
        }

        lua_pushboolean(L, read_scriptable_flag(prop));
        return 1;
    }

    inline int setscriptable(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        luaL_checktype(L, 2, LUA_TSTRING);
        luaL_checktype(L, 3, LUA_TBOOLEAN);

        uintptr_t inst = 0, prop = 0;
        if (!resolve_property(L, inst, prop) || !prop)
        {
            lua_pushboolean(L, false);
            return 1;
        }

        bool wasScriptable = read_scriptable_flag(prop);
        if (const auto instIt = scriptable_overrides.find(inst); instIt != scriptable_overrides.end())
        {
            if (const auto propIt = instIt->second.find(prop); propIt != instIt->second.end())
                wasScriptable = propIt->second;
        }

        const bool state = lua_toboolean(L, 3) != 0;
        scriptable_overrides[inst][prop] = state;

        lua_pushboolean(L, wasScriptable);
        return 1;
    }

    inline const char* validate_instance_and_property_args(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        if (lua_objlen(L, 1) < sizeof(uintptr_t))
            luaL_argerror(L, 1, "Expected an Instance");
        if (lua_type(L, 2) != LUA_TSTRING)
            luaL_typeerrorL(L, 2, "string");
        return lua_tostring(L, 2);
    }

    inline int gethiddenproperty(lua_State* L)
    {
        constexpr int BinaryStringType = 30;
        constexpr int SharedStringType = 63;
        constexpr int StringType = 6;

        const char* propertyName = validate_instance_and_property_args(L);

        uintptr_t instance = 0, propertyDescriptor = 0;
        if (!resolve_property(L, instance, propertyDescriptor) || !instance || !propertyDescriptor)
            luaL_error(L, "Property '%s' does not exist", propertyName);

        const bool hidden = !read_scriptable_flag(propertyDescriptor);

        if (push_property_value_direct(L, instance, propertyDescriptor))
        {
            lua_pushboolean(L, hidden);
            return 2;
        }

        uint32_t originalFlags = 0;
        if (!read_value(propertyDescriptor + Offsets::Instance::PropertyDescriptorBitFlags, originalFlags))
        {
            lua_pushnil(L);
            lua_pushboolean(L, hidden);
            return 2;
        }

        const uintptr_t flagsAddress = propertyDescriptor + Offsets::Instance::PropertyDescriptorBitFlags;
        const uintptr_t typeDescriptor = seh_read_ptr(propertyDescriptor + Offsets::Instance::PropertyTypeInfo);
        int originalType = -1;
        uintptr_t typeAddress = 0;
        if (typeDescriptor && can_read(typeDescriptor + Offsets::Instance::TypeInfoNum, sizeof(int)))
        {
            typeAddress = typeDescriptor + Offsets::Instance::TypeInfoNum;
            read_value(typeAddress, originalType);
        }

        bool flagsChanged = false, typeChanged = false;
        __try
        {
            *reinterpret_cast<uint32_t*>(flagsAddress) = originalFlags | 0x10u;
            flagsChanged = true;
            if ((originalType == BinaryStringType || originalType == SharedStringType) && typeAddress)
            {
                *reinterpret_cast<int*>(typeAddress) = StringType;
                typeChanged = true;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
        }

        const int top = lua_gettop(L);
        lua_pushcfunction(L, protected_getfield, "gethiddenproperty");
        lua_pushvalue(L, 1);
        lua_pushstring(L, propertyName);
        const int status = lua_pcall(L, 2, 1, 0);

        __try
        {
            if (typeChanged && typeAddress)
                *reinterpret_cast<int*>(typeAddress) = originalType;
            if (flagsChanged)
                *reinterpret_cast<uint32_t*>(flagsAddress) = originalFlags;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
        }

        if (status != LUA_OK)
        {
            lua_settop(L, top);
            lua_pushnil(L);
            lua_pushboolean(L, hidden);
            return 2;
        }

        lua_pushboolean(L, hidden);
        return 2;
    }

    inline int sethiddenproperty(lua_State* L)
    {
        constexpr int BinaryStringType = 30;
        constexpr int SharedStringType = 63;
        constexpr int StringType = 6;

        const char* propertyName = validate_instance_and_property_args(L);
        luaL_checkany(L, 3);

        uintptr_t instance = 0, propertyDescriptor = 0;
        if (!resolve_property(L, instance, propertyDescriptor) || !instance || !propertyDescriptor)
            luaL_error(L, "Property '%s' does not exist", propertyName);

        const bool hidden = !read_scriptable_flag(propertyDescriptor);

        uint32_t originalFlags = 0;
        if (!read_value(propertyDescriptor + Offsets::Instance::PropertyDescriptorBitFlags, originalFlags))
        {
            lua_pushnil(L);
            return 1;
        }

        const uintptr_t flagsAddress = propertyDescriptor + Offsets::Instance::PropertyDescriptorBitFlags;
        const uintptr_t typeDescriptor = seh_read_ptr(propertyDescriptor + Offsets::Instance::PropertyTypeInfo);
        int originalType = -1;
        uintptr_t typeAddress = 0;
        if (typeDescriptor && can_read(typeDescriptor + Offsets::Instance::TypeInfoNum, sizeof(int)))
        {
            typeAddress = typeDescriptor + Offsets::Instance::TypeInfoNum;
            read_value(typeAddress, originalType);
        }

        bool flagsChanged = false, typeChanged = false;
        __try
        {
            if (hidden)
            {
                *reinterpret_cast<uint32_t*>(flagsAddress) = originalFlags | 0x10u;
                flagsChanged = true;
            }
            if ((originalType == BinaryStringType || originalType == SharedStringType) && typeAddress)
            {
                *reinterpret_cast<int*>(typeAddress) = StringType;
                typeChanged = true;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
        }

        const bool didSet = set_property_value(L, 1, 2, 3);

        __try
        {
            if (typeChanged && typeAddress)
                *reinterpret_cast<int*>(typeAddress) = originalType;
            if (flagsChanged)
                *reinterpret_cast<uint32_t*>(flagsAddress) = originalFlags;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
        }

        if (!didSet)
        {
            lua_pushnil(L);
            return 1;
        }

        lua_pushboolean(L, hidden);
        return 1;
    }

    inline int getcallbackvalue(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        luaL_checktype(L, 2, LUA_TSTRING);

        uintptr_t trackedInstance = 0;
        void* userdata = lua_touserdata(L, 1);
        if (userdata)
            read_value(reinterpret_cast<uintptr_t>(userdata), trackedInstance);

        const char* propertyName = lua_tostring(L, 2);
        if (trackedInstance && propertyName)
        {
            if (const auto instIt = callback_values.find(trackedInstance); instIt != callback_values.end())
            {
                if (const auto cbIt = instIt->second.find(propertyName);
                    cbIt != instIt->second.end() && cbIt->second.Generation == globals::generation.load())
                {
                    lua_rawgeti(L, LUA_REGISTRYINDEX, cbIt->second.FunctionRef);
                    if (lua_isfunction(L, -1))
                        return 1;
                    lua_pop(L, 1);
                }
            }
        }

        uintptr_t instance = 0, descriptor = 0;
        if (!resolve_property(L, instance, descriptor))
            luaL_argerror(L, 2, "callback property does not exist");

        int32_t relativeOffset = 0;
        if (!read_value(descriptor + Offsets::Instance::CallbackDesc::InstanceOffset, relativeOffset) || relativeOffset == 0)
            luaL_argerror(L, 2, "property is not a callback");

        const uintptr_t holder = static_cast<std::uintptr_t>(static_cast<std::intptr_t>(instance) + static_cast<std::intptr_t>(relativeOffset));

        uintptr_t owner = 0, callback = 0, cbCtx = 0, liveRef = 0;
        uint32_t funcRef = 0;

        if (!read_value(holder + Offsets::Instance::CallbackChain::HolderObject, owner) || !owner ||
            !read_value(owner + Offsets::Instance::CallbackChain::CaptureObject, callback) || !callback ||
            !read_value(callback + Offsets::Instance::CallbackChain::CaptureContext, cbCtx) || !cbCtx ||
            !read_value(cbCtx + Offsets::Instance::CallbackChain::ContextLiveRef, liveRef) || !liveRef ||
            !read_value(liveRef + Offsets::Instance::CallbackChain::LiveRefValueRef, funcRef) || funcRef == 0 ||
            funcRef > 0x1000000)
        {
            lua_pushnil(L);
            return 1;
        }

        lua_rawgeti(L, LUA_REGISTRYINDEX, static_cast<int>(funcRef));
        if (!lua_isfunction(L, -1))
        {
            lua_pop(L, 1);
            lua_pushnil(L);
        }
        return 1;
    }

    inline int gethiddenproperties(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        void* userdata = lua_touserdata(L, 1);
        if (!userdata || !can_read(reinterpret_cast<uintptr_t>(userdata)))
        {
            lua_newtable(L);
            return 1;
        }
        const uintptr_t inst = *reinterpret_cast<uintptr_t*>(userdata);
        if (!inst)
        {
            lua_newtable(L);
            return 1;
        }

        const auto all_props = get_all_properties_for_instance(inst);
        lua_newtable(L);
        const int result_table = lua_gettop(L);
        std::unordered_set<std::string> added;

        for (uintptr_t prop_desc : all_props)
        {
            const char* prop_name = get_property_name(prop_desc);
            if (!prop_name || !prop_name[0] || added.contains(prop_name))
                continue;
            if (read_scriptable_flag(prop_desc))
                continue;
            added.insert(prop_name);

            lua_pushcfunction(L, gethiddenproperty, "gethiddenproperty");
            lua_pushvalue(L, 1);
            lua_pushstring(L, prop_name);
            if (lua_pcall(L, 2, 2, 0) == LUA_OK)
            {
                lua_pop(L, 1);
                if (!lua_isnil(L, -1))
                    lua_setfield(L, result_table, prop_name);
                else
                    lua_pop(L, 1);
            }
            else
            {
                lua_pop(L, 1);
            }
        }
        return 1;
    }

    inline void Load(lua_State* L)
    {
        globals::RegisterGlobal(L, envobfuscate("isscriptable").decrypt().c_str(), isscriptable);
        globals::RegisterGlobal(L, envobfuscate("setscriptable").decrypt().c_str(), setscriptable);
        globals::RegisterGlobal(L, envobfuscate("gethiddenproperty").decrypt().c_str(), gethiddenproperty);
        globals::RegisterGlobal(L, envobfuscate("sethiddenproperty").decrypt().c_str(), sethiddenproperty);
        globals::RegisterGlobal(L, envobfuscate("gethiddenproperties").decrypt().c_str(), gethiddenproperties);
        globals::RegisterGlobal(L, envobfuscate("getcallbackvalue").decrypt().c_str(), getcallbackvalue);
        globals::RegisterGlobal(L, envobfuscate("getcallbackmember").decrypt().c_str(), getcallbackvalue);
    }
}
