#pragma once

#include <include.hpp>
#include <bitset>
#include <lmem.h>

namespace Instance {
    int invalidatereference(lua_State* L)
    {
        const auto lpInstance = *static_cast<void**>(lua_touserdata(L, 1));

        lua_pushlightuserdata(L, reinterpret_cast<void*>(Roblox::PushInstancePtr));
        lua_gettable(L, LUA_REGISTRYINDEX);

        const auto prev = lua_gettop(L);
        {
            lua_pushvalue(L, -1);
            lua_pushlightuserdata(L, lpInstance);
            lua_gettable(L, -2);

            if (lua_type(L, -1) == LUA_TNIL)
                luaL_argerror(L, 1, obfuscate("The reference cannot be invalidated (not in cache)").decrypt().c_str());
        }
        lua_settop(L, prev);

        lua_pushlightuserdata(L, lpInstance);
        lua_pushnil(L);
        lua_settable(L, -3);

        return 0;
    }

    int createCoreGuiRef(lua_State* L)
    {
        if (globals::CoreGuiRef != LUA_NOREF) {
            return globals::CoreGuiRef;
        }

        lua_getglobal(L, obfuscate("Instance").decrypt().c_str());
        lua_getfield(L, -1, obfuscate("new").decrypt().c_str());
        lua_remove(L, -2);
        lua_pushstring(L, obfuscate("Folder").decrypt().c_str());
        lua_call(L, 1, 1);
        lua_pushstring(L, obfuscate("xvdxzcxvdcvxvcfdvcx").decrypt().c_str());
        lua_setfield(L, -2, obfuscate("Name").decrypt().c_str());


        lua_getglobal(L, obfuscate("game").decrypt().c_str());
        lua_getfield(L, -1, obfuscate("CoreGui").decrypt().c_str());
        lua_pushvalue(L, -1);
        lua_setfield(L, -4, obfuscate("Parent").decrypt().c_str());

        static const std::string debugName = std::string(obfuscate("goodbye ref ty don't refcheck me again thanks").decrypt().view());
        lua_pushcclosure(L, invalidatereference, debugName.c_str(), 0);
        lua_pushvalue(L, -2);
        lua_call(L, 1, 0);

        lua_pop(L, 2);
        globals::CoreGuiRef = lua_ref(L, -1);
        lua_pop(L, 1);


        return globals::CoreGuiRef;
    }

    int gethui(lua_State* L)
    {
        lua_check(L, 0);

        lua_getref(L, createCoreGuiRef(L));

        return 1;
    }

    int getinstances(lua_State* L)
    {
        lua_check(L, 0);

        lua_pushvalue(L, LUA_REGISTRYINDEX);
        lua_pushlightuserdata(L, reinterpret_cast<void*>(Roblox::PushInstancePtr));
        lua_rawget(L, -2);
        lua_remove(L, -2);

        if (!lua_istable(L, -1)) { lua_pop(L, 1); lua_pushnil(L); return 1; }

        lua_newtable(L);
        int index = 0;

        for (lua_pushnil(L); lua_next(L, -3); lua_pop(L, 1)) {
            if (!lua_isnil(L, -1) && EnvUtils::isInstanceOnStack(L)) {
                lua_pushinteger(L, ++index);
                lua_pushvalue(L, -2);
                lua_settable(L, -5);
            }
        }

        lua_remove(L, -2);
        return 1;
    }

    int getnilinstances(lua_State* L)
    {
        lua_check(L, 0);

        lua_pushvalue(L, LUA_REGISTRYINDEX);
        lua_pushlightuserdata(L, reinterpret_cast<void*>(Roblox::PushInstancePtr));
        lua_rawget(L, -2);
        lua_remove(L, -2);

        if (!lua_istable(L, -1)) { lua_pop(L, 1); lua_pushnil(L); return 1; }

        lua_newtable(L);
        int index = 0;

        for (lua_pushnil(L); lua_next(L, -3); lua_pop(L, 1)) {
            if (lua_isnil(L, -1) || !EnvUtils::isInstanceOnStack(L)) continue;

            lua_getfield(L, -1, obfuscate("Parent").decrypt().c_str());
            const bool isNil = lua_isnil(L, -1);
            lua_pop(L, 1);

            if (isNil) {
                lua_pushinteger(L, ++index);
                lua_pushvalue(L, -2);
                lua_settable(L, -5);
            }
        }

        lua_remove(L, -2);
        return 1;
    }

    int firetouchinterest(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        luaL_checktype(L, 2, LUA_TUSERDATA);
        luaL_argexpected(L, lua_isboolean(L, 3) || lua_isnumber(L, 3), 3, obfuscate("Bool or Number").decrypt().c_str());

        if (std::string(luaL_typename(L, 1)) != obfuscate("Instance").decrypt().c_str())
            luaL_typeerror(L, 1, obfuscate("Instance").decrypt().c_str());

        if (std::string(luaL_typename(L, 2)) != obfuscate("Instance").decrypt().c_str())
            luaL_typeerror(L, 2, obfuscate("Instance").decrypt().c_str());

        lua_getfield(L, 1, obfuscate("IsA").decrypt().c_str());
        lua_pushvalue(L, 1);
        lua_pushstring(L, obfuscate("BasePart").decrypt().c_str());
        lua_call(L, 2, 1);

        const bool bp_1 = lua_toboolean(L, -1);
        lua_pop(L, 1);

        lua_getfield(L, 1, obfuscate("IsA").decrypt().c_str());
        lua_pushvalue(L, 2);
        lua_pushstring(L, obfuscate("BasePart").decrypt().c_str());
        lua_call(L, 2, 1);

        const bool bp_2 = lua_toboolean(L, -1);
        lua_pop(L, 1);

        luaL_argexpected(L, bp_1, 1, obfuscate("BasePart").decrypt().c_str());
        luaL_argexpected(L, bp_2, 2, obfuscate("BasePart").decrypt().c_str());

        const uintptr_t basePart1 = *static_cast<uintptr_t*>(lua_touserdata(L, 1));
        if (!basePart1)
            luaL_argerror(L, 1, obfuscate("nil instance").decrypt().c_str());

        const uintptr_t basePart2 = *static_cast<uintptr_t*>(lua_touserdata(L, 2));
        if (!basePart2)
            luaL_argerror(L, 2, obfuscate("nil instance").decrypt().c_str());

        const uintptr_t Primitive1 = *reinterpret_cast<uintptr_t*>(basePart1 + Offsets::Instance::Primitive);
        if (!Primitive1)
            luaL_argerror(L, 1, obfuscate("failed to get primitive").decrypt().c_str());

        const uintptr_t Primitive2 = *reinterpret_cast<uintptr_t*>(basePart2 + Offsets::Instance::Primitive);
        if (!Primitive2)
            luaL_argerror(L, 2, obfuscate("failed to get primitive").decrypt().c_str());

        const uintptr_t Overlap1 = *reinterpret_cast<uintptr_t*>(Primitive1 + Offsets::Instance::Overlap);
        if (!Overlap1)
            luaL_argerror(L, 1, obfuscate("failed to get overlap").decrypt().c_str());

        const uintptr_t Overlap2 = *reinterpret_cast<uintptr_t*>(Primitive2 + Offsets::Instance::Overlap);
        if (!Overlap2)
            luaL_argerror(L, 2, obfuscate("failed to get overlap").decrypt().c_str());

        if (Overlap1 != Overlap2)
            luaL_error(L, obfuscate("overlap in a different world").decrypt().c_str());

        const int Fire = lua_isboolean(L, 3) ? (!lua_toboolean(L, 3) ? 1 : 0) : (lua_tointeger(L, 3) != 0 ? 1 : 0);

        Roblox::FireTouchInterest(Overlap2, Primitive1, Primitive2, Fire, 1);
        return 0;
    }


    int fireproximityprompt(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);

        lua_getglobal(L, obfuscate("typeof").decrypt().c_str());
        lua_pushvalue(L, 1);
        lua_call(L, 1, 1);
        const bool inst = (strcmp(lua_tolstring(L, -1, 0), obfuscate("Instance").decrypt().c_str()) == 0);
        lua_pop(L, 1);

        if (!inst)
            luaL_argerror(L, 1, obfuscate("Expected an Instance").decrypt().c_str());

        lua_getfield(L, 1, obfuscate("IsA").decrypt().c_str());
        lua_pushvalue(L, 1);
        lua_pushstring(L, obfuscate("ProximityPrompt").decrypt().c_str());
        lua_call(L, 2, 1);
        const bool expected = lua_toboolean(L, -1);
        lua_pop(L, 1);

        if (!expected)
            luaL_argerror(L, 1, obfuscate("Expected a ProximityPrompt").decrypt().c_str());

        reinterpret_cast<int(__thiscall*)(std::uintptr_t)>(Roblox::FireProximityPrompt)(*reinterpret_cast<uintptr_t*>(lua_touserdata(L, 1)));
        return 0;
    }
    int fireclickdetector(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);

        auto FireDistance = luaL_optnumber(L, 2, 0);
        const std::string EventName = luaL_optstring(L, 3, obfuscate("MouseClick").decrypt().c_str());

        lua_getglobal(L, obfuscate("game").decrypt().c_str());
        lua_getfield(L, -1, obfuscate("GetService").decrypt().c_str());
        lua_insert(L, -2);
        lua_pushstring(L, obfuscate("Players").decrypt().c_str());
        lua_call(L, 2, 1);

        lua_getglobal(L, envobfuscate("cloneref").decrypt().c_str());
        lua_insert(L, -2);
        lua_call(L, 1, 1);

        lua_getfield(L, -1, obfuscate("LocalPlayer").decrypt().c_str());

        if (strcmp(EventName.c_str(), obfuscate("MouseClick").decrypt().c_str()) == 0)
        {
            Roblox::FireMouseClick(*static_cast<void**>(lua_touserdata(L, 1)), FireDistance, *static_cast<void**>(lua_touserdata(L, -1)));
        }
        else if (strcmp(EventName.c_str(), obfuscate("RightMouseClick").decrypt().c_str()) == 0)
        {
            Roblox::FireRightMouseClick(*static_cast<void**>(lua_touserdata(L, 1)), FireDistance, *static_cast<void**>(lua_touserdata(L, -1)));
        }
        else if (strcmp(EventName.c_str(), obfuscate("MouseHoverEnter").decrypt().c_str()) == 0)
        {
            Roblox::FireMouseHover(*static_cast<void**>(lua_touserdata(L, 1)), *static_cast<void**>(lua_touserdata(L, -1)));
        }
        else if (strcmp(EventName.c_str(), obfuscate("MouseHoverLeave").decrypt().c_str()) == 0)
        {
            Roblox::FireMouseHoverLeave(*static_cast<void**>(lua_touserdata(L, 1)), *static_cast<void**>(lua_touserdata(L, -1)));
        }

        return 0;
    }

    namespace scriptableutils
    {
        std::vector<std::tuple<uintptr_t, std::string, bool>> script_able_cache;
        std::vector<std::pair<std::string, bool>> default_property_states;
    
        void change_scriptable_state(uintptr_t instance, const std::string& property, bool new_state) {
            for (auto& [cachedInstance, cachedProperty, state] : script_able_cache) {
                if (cachedInstance == instance && cachedProperty == property) {
                    state = new_state;
                    return;
                }
            }
    
            script_able_cache.emplace_back(instance, property, new_state);
        }
    
        std::optional<bool> get_scriptable_state(uintptr_t instance, const std::string& property) {
            for (auto& [cachedInstance, cachedProperty, state] : script_able_cache) {
                if (cachedInstance == instance && cachedProperty == property) {
                    return state;
                }
            }
    
            for (auto& [cachedProperty, state] : default_property_states) {
                if (cachedProperty == property) {
                    return state;
                }
            }
    
            return std::nullopt;
        }
    
        int getCachedScriptableProperty(uintptr_t instance, std::string property) {
            for (auto& cacheData : script_able_cache) {
                uintptr_t instanceAddress = std::get<0>(cacheData);
                std::string instanceProperty = std::get<1>(cacheData);
    
                if (instanceAddress == instance && instanceProperty == property) {
                    return std::get<2>(cacheData);
                }
            }
    
            return -1;
        };
    
    
        int getCachedDefultScriptableProperty(std::string property) {
            for (auto& cacheData : default_property_states) {
                if (cacheData.first == property) {
                    return cacheData.second;
                }
            }
    
            return -1;
        };
    
        bool findAndUpdateScriptAbleCache(uintptr_t instance, std::string property, bool state) {
            for (auto& cacheData : script_able_cache) {
                uintptr_t instanceAddress = std::get<0>(cacheData);
                std::string instanceProperty = std::get<1>(cacheData);
    
                if (instanceAddress == instance && instanceProperty == property) {
                    std::get<2>(cacheData) = state;
                    return true;
                }
            }
    
            return false;
        }
    
        void addDefaultPropertyState(std::string property, bool state) {
            bool hasDefault = false;
    
            for (auto& cacheData : default_property_states) {
                if (cacheData.first == property) {
                    hasDefault = true;
                    break;
                }
            }
    
            if (!hasDefault) {
                default_property_states.push_back({ property, state });
            }
        };
    
        namespace InstancesHelper {
            bool luau_isscriptable(uintptr_t Property)
            {
                auto scriptable = *reinterpret_cast<uintptr_t*>(Property + Offsets::Instance::Scriptable);
                return scriptable & Offsets::Instance::ScriptableMask;
            };
    
            void luau_setscriptable(uintptr_t property, bool enabled)
            {
                *reinterpret_cast<uintptr_t*>(property + Offsets::Instance::Scriptable) = enabled ? 0xFF : 0x0;
            };
        };
    }
    
    int setscriptable(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        luaL_checktype(L, 2, LUA_TSTRING);
        luaL_checktype(L, 3, LUA_TBOOLEAN);
    
        const auto userData = lua_touserdata(L, 1);
        const auto InstancePtr = *reinterpret_cast<uintptr_t*>(userData);
        const auto scriptableBool = lua_toboolean(L, 3);
    
        int Atom;
        auto Property = lua_tostringatom(L, 2, &Atom);
    
        const auto KTable = (uintptr_t*)Offsets::Extras::KTable;
        auto Descriptor = KTable[Atom];
        if (!Descriptor) {
            lua_pushnil(L);
            return 1;
        }
    
        auto ClassDescriptor = *(uintptr_t*)(InstancePtr + Offsets::Instance::ClassDescriptor);
        const auto Prop = Roblox::GetProperty(ClassDescriptor + Offsets::Instance::PropertyHashTable, &Descriptor);
        if (!Prop) {
            lua_pushboolean(L, false);
            return 1;
        }
    
        if (!scriptableutils::findAndUpdateScriptAbleCache(InstancePtr, Property, scriptableBool))
            scriptableutils::script_able_cache.push_back({ InstancePtr, Property, scriptableBool });
    
        std::uint64_t scriptable = *reinterpret_cast<std::uint64_t*>(Prop + Offsets::Instance::Scriptable);
        bool wasScriptAble = scriptable & Offsets::Instance::ScriptableMask;
    
        scriptableutils::addDefaultPropertyState(Property, scriptable & Offsets::Instance::ScriptableMask);
    
        *reinterpret_cast<std::uint64_t*>(Prop + Offsets::Instance::Scriptable) = std::bitset< 32 >{ scriptable }.set(4, scriptableBool).to_ulong();
        lua_pushboolean(L, wasScriptAble);
        return 1;
    }
    
    int isscriptable(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);
        luaL_checktype(L, 2, LUA_TSTRING);
    
        const auto userData = lua_touserdata(L, 1);
        const auto InstancePtr = *reinterpret_cast<uintptr_t*>(userData);
    
        int Atom;
        auto Property = lua_tostringatom(L, 2, &Atom);
    
        auto Descriptor = Roblox::KTable[Atom];
        if (!Descriptor) {
            lua_pushnil(L);
            return 1;
        }
    
        auto ClassDescriptor = *(uintptr_t*)(InstancePtr + Offsets::Instance::ClassDescriptor);
    
        const auto Prop = Roblox::GetProperty(ClassDescriptor + Offsets::Instance::PropertyHashTable, &Descriptor);
        if (!Prop) {
            lua_pushboolean(L, false);
            return 1;
        }
    
        int cachedProperty = scriptableutils::getCachedScriptableProperty(InstancePtr, Property);
        int cachedDefaultProperty = scriptableutils::getCachedDefultScriptableProperty(Property);
    
        if (cachedProperty != -1) {
            lua_pushboolean(L, cachedProperty);
            return 1;
        }
    
        if (cachedDefaultProperty != -1) {
            lua_pushboolean(L, cachedDefaultProperty);
            return 1;
        }
    
        uintptr_t PropertyFlagsPtr = Prop + Offsets::Instance::Scriptable;
        if (!PropertyFlagsPtr)
            luaL_error(L, obfuscate("Cannot check scriptability of the hidden property '%s'").decrypt().c_str(), Property);
    
        uintptr_t PropertyFlags = *reinterpret_cast<uintptr_t*>(PropertyFlagsPtr);
    
        lua_pushboolean(L, PropertyFlags & Offsets::Instance::ScriptableMask);
        return 1;
    }
    
    //int gethiddenproperty(lua_State* L)
    //{
    //    luaL_checktype(L, 1, LUA_TUSERDATA);
    //    luaL_checktype(L, 2, LUA_TSTRING);
    //
    //    const std::string ud_t = luaL_typename(L, 1);
    //    if (ud_t != "Instance")
    //        luaL_typeerrorL(L, 1, "Instance");
    //
    //    const uintptr_t instance = *static_cast<uintptr_t*>(lua_touserdata(L, 1));
    //    if (!instance) {
    //        return 0;
    //    }
    //
    //    int atom{};
    //    auto property_name = lua_tostringatom(L, 2, &atom);
    //
    //    uintptr_t prop_desc = Roblox::KTable[atom];
    //    if (!prop_desc) {
    //        return 0;
    //    }
    //
    //    const uintptr_t class_desc = *reinterpret_cast<uintptr_t*>(instance + Offsets::Instance::ClassDescriptor);
    //    if (!class_desc) {
    //        return 0;
    //    }
    //
    //    const auto property_descriptor = reinterpret_cast<uintptr_t>(Roblox::GetProperty(class_desc + Offsets::Instance::PropertyHashTable, &prop_desc));
    //    if (!property_descriptor) {
    //        luaL_error(L, "Property doesn't exist");
    //        return 0;
    //    }
    //
    //    RBX::DescriptorType PropertyType = *reinterpret_cast<RBX::DescriptorType*>(property_descriptor + 0x8);
    //    if (PropertyType != RBX::DescriptorType::DescriptorType_Property) {
    //        return 0;
    //    }
    //
    //    uintptr_t Property = *reinterpret_cast<uintptr_t*>(property_descriptor);
    //    if (!Property) {
    //        return 0;
    //    }
    //
    //    const uintptr_t get_set_impl = *reinterpret_cast<uintptr_t*>(Property + Offsets::Instance::get_set);
    //    if (!get_set_impl) {
    //        return 0;
    //    }
    //
    //    const uintptr_t get_set_vft = *reinterpret_cast<uintptr_t*>(get_set_impl);
    //    const uintptr_t getter = *reinterpret_cast<uintptr_t*>(get_set_vft + Offsets::Instance::getter);
    //    if (!getter) {
    //        return 0;
    //    }
    //
    //    const uintptr_t ttype = *reinterpret_cast<uintptr_t*>(Property + Offsets::Instance::ttype);
    //    if (!ttype) {
    //        return 0;
    //    }
    //
    //    const int type_number = *reinterpret_cast<int*>(ttype + Offsets::Instance::ttype_number);
    //
    //    lua_pushcclosure(L, isscriptable, 0, 0);
    //    lua_pushvalue(L, 1);
    //    lua_pushstring(L, property_name);
    //    lua_call(L, 2, 1);
    //    const bool is_scriptable = lua_toboolean(L, -1);
    //    lua_pop(L, 1);
    //
    //    if (type_number == RBX::reflection::ReflectionType::ReflectionType_Bool) {
    //        const auto bool_getter = reinterpret_cast<bool(__fastcall*)(uintptr_t, uintptr_t)>(getter);
    //        const bool result = bool_getter(get_set_impl, instance);
    //
    //        lua_pushboolean(L, result);
    //        lua_pushboolean(L, !is_scriptable);
    //        return 2;
    //    }
    //    else if (type_number == RBX::reflection::ReflectionType_Int) {
    //        const auto int_getter = reinterpret_cast<int(__fastcall*)(uintptr_t, uintptr_t)>(getter);
    //        const int result = int_getter(get_set_impl, instance);
    //
    //        lua_pushinteger(L, result);
    //        lua_pushboolean(L, !is_scriptable);
    //        return 2;
    //    }
    //    else if (type_number == RBX::reflection::ReflectionType_Float) {
    //        const auto float_getter = reinterpret_cast<float(__fastcall*)(uintptr_t, uintptr_t)>(getter);
    //        const float result = float_getter(get_set_impl, instance);
    //
    //        lua_pushnumber(L, result);
    //        lua_pushboolean(L, !is_scriptable);
    //        return 2;
    //    }
    //    else if (type_number == RBX::reflection::ReflectionType_String) {
    //        const auto string_getter = reinterpret_cast<void(__fastcall*)(uintptr_t, std::string*, uintptr_t)>(getter);
    //        std::string result{};
    //        string_getter(get_set_impl, &result, instance);
    //
    //        //RBX::Functions->r_print(1, "string getter: %p", (getter - (uintptr_t) GetModuleHandleA(0)));
    //        lua_pushlstring(L, result.data(), result.size());
    //        lua_pushboolean(L, !is_scriptable);
    //        return 2;
    //    }
    //    else if (type_number == RBX::reflection::ReflectionType_BinaryString) {
    //        const auto string_getter = reinterpret_cast<void(__fastcall*)(uintptr_t, uintptr_t*, uintptr_t)>(getter);
    //        uintptr_t result[100]{};
    //        string_getter(get_set_impl, result, instance);
    //
    //        const std::string res = *reinterpret_cast<std::string*>(result);
    //        //RBX::Functions->r_print(1, "binary result: %p", *result);
    //        lua_pushlstring(L, res.data(), res.size());
    //        lua_pushboolean(L, !is_scriptable);
    //        return 2;
    //    }
    //    else if (type_number == RBX::reflection::ReflectionType_SharedString or type_number == RBX::reflection::ReflectionType::ReflectionType_DateTime) {
    //
    //        const auto shared_string_getter = reinterpret_cast<void(__fastcall*)(uintptr_t, RBX::shared_string_t**, uintptr_t)>(getter);
    //        RBX::shared_string_t* result{};
    //        shared_string_getter(get_set_impl, &result, instance);
    //
    //        lua_pushlstring(L, result->content.c_str(), result->content.size());
    //        lua_pushboolean(L, !is_scriptable);
    //        return 2;
    //    }
    //    else if (type_number == RBX::reflection::ReflectionType_SystemAddress) {
    //        const auto system_address_getter = reinterpret_cast<void(__fastcall*)(uintptr_t, RBX::system_address_t*, uintptr_t)>(getter);
    //        RBX::system_address_t result{};
    //        system_address_getter(get_set_impl, &result, instance);
    //
    //        lua_pushinteger(L, result.remote_id.peer_id);
    //        lua_pushboolean(L, !is_scriptable);
    //        return 2;
    //    }
    //    else {
    //        lua_pushcclosure(L, setscriptable, 0, 0);
    //        lua_pushvalue(L, 1);
    //        lua_pushstring(L, property_name);
    //        lua_pushboolean(L, true);
    //        lua_call(L, 3, 1);
    //        lua_pop(L, 1);
    //
    //        lua_getfield(L, 1, property_name);
    //
    //        lua_pushcclosure(L, setscriptable, 0, 0);
    //        lua_pushvalue(L, 1);
    //        lua_pushstring(L, property_name);
    //        lua_pushboolean(L, is_scriptable);
    //        lua_call(L, 3, 1);
    //        lua_pop(L, 1);
    //
    //        lua_pushboolean(L, !is_scriptable);
    //        return 2;
    //    }
    //
    //    return 0;
    //}
    //
    //int sethiddenproperty(lua_State* L)
    //{
    //    luaL_checktype(L, 1, LUA_TUSERDATA); // instance
    //    luaL_checktype(L, 2, LUA_TSTRING); // property name
    //    luaL_checkany(L, 3); // value
    //
    //    const char* prop_name = lua_tostring(L, 2);
    //
    //    // isscriptable(instance, property name) -> bool
    //    lua_pushcclosure(L, isscriptable, 0, 0);
    //    lua_pushvalue(L, 1);
    //    lua_pushstring(L, prop_name);
    //    lua_call(L, 2, 1);
    //
    //    bool was_scriptable = lua_toboolean(L, -1);
    //    lua_pop(L, 1);
    //
    //    // setscriptable(instance, property name, true)
    //    lua_pushcclosure(L, setscriptable, 0, 0);
    //    lua_pushvalue(L, 1);
    //    lua_pushstring(L, prop_name);
    //    lua_pushboolean(L, true);
    //    lua_pcall(L, 3, 1, 0);
    //    lua_pop(L, 1);
    //
    //    // instance[prop_name] = value
    //    lua_pushvalue(L, 3);
    //    lua_setfield(L, 1, prop_name);
    //
    //    lua_pushcclosure(L, setscriptable, 0, 0);
    //    lua_pushvalue(L, 1);
    //    lua_pushstring(L, prop_name);
    //    lua_pushboolean(L, was_scriptable);
    //    lua_pcall(L, 3, 1, 0);
    //    lua_pop(L, 1);
    //
    //    lua_pushboolean(L, !was_scriptable);
    //    return 1;
    //}
    //
    //int isnetworkowner(lua_State* L)
    //{
    //    luaL_checktype(L, 1, LUA_TUSERDATA);
    //
    //    const std::string ud_t = luaL_typename(L, 1);
    //    if (ud_t != "Instance")
    //        luaL_typeerrorL(L, 1, "Instance");
    //
    //    // part:IsA(this, "BasePart")
    //    lua_getfield(L, 1, "IsA");
    //    lua_pushvalue(L, 1);
    //    lua_pushstring(L, "BasePart");
    //    lua_call(L, 2, 1);
    //
    //    if (!lua_toboolean(L, -1)) {
    //        luaL_argerror(L, 1, "Expected BasePart");
    //    }
    //
    //    lua_pop(L, 1);
    //
    //    lua_getglobal(L, "gethiddenproperty");
    //    lua_pushvalue(L, 1);
    //    lua_pushstring(L, "NetworkOwnerV3");
    //    lua_call(L, 2, 1);
    //
    //    double owner = luaL_checknumber(L, -1);
    //    lua_pop(L, 1);
    //
    //    lua_pushboolean(L, owner >= 4);
    //    return 1;
    //}
    //
    //int getcallbackvalue(lua_State* L)
    //{
    //    luaL_checktype(L, 1, LUA_TUSERDATA);
    //    luaL_checktype(L, 2, LUA_TSTRING);
    //
    //    if (strcmp(luaL_typename(L, 1), "Instance"))
    //        luaL_typeerror(L, 1, "Instance");
    //
    //    uintptr_t Instance = *reinterpret_cast<uintptr_t*>(lua_touserdata(L, 1));
    //
    //    int atom{ 0 };
    //    const char* propertyName = lua_tostringatom(L, 2, &atom);
    //
    //    uintptr_t PropertyNameDescriptor = Roblox::KTable[atom];
    //    if (!PropertyNameDescriptor) {
    //        lua_pushnil(L);
    //        return 1;
    //    }
    //
    //    uintptr_t game = 0;
    //    lua_getfield(L, LUA_GLOBALSINDEX, "game");
    //    if (void* g = lua_touserdata(L, -1)) {
    //        game = *reinterpret_cast<uintptr_t*>(g);
    //    }
    //    lua_pop(L, 1);
    //
    //    uintptr_t classDescriptor = *reinterpret_cast<uintptr_t*>(Instance + Offsets::Instance::ClassDescriptor);
    //
    //    uintptr_t PropertyData = reinterpret_cast<uintptr_t>(Roblox::GetProperty(classDescriptor + Offsets::Instance::PropertyHashTable, &PropertyNameDescriptor));
    //    if (!PropertyData) {
    //        lua_pushnil(L);
    //        return 1;
    //    }
    //
    //    const auto PropertyType = *reinterpret_cast<int*>(PropertyData + 0x8);
    //    if (PropertyType != RBX::DescriptorType::DescriptorType_Callback) {
    //        lua_pushnil(L);
    //        return 1;
    //    }
    //
    //    uintptr_t Property = *reinterpret_cast<uintptr_t*>(PropertyData);
    //
    //    const int32_t PropertyOffset = *reinterpret_cast<int32_t*>(Property + 0x80);
    //
    //    uintptr_t CloseOffset = (Instance == game) ? 0x1C8 : 0x0;
    //
    //    uintptr_t CallbackStart = *reinterpret_cast<uintptr_t*>(Instance + PropertyOffset - CloseOffset + 0x38);
    //    if (!CallbackStart) {
    //        lua_pushnil(L);
    //        return 1;
    //    }
    //
    //    uintptr_t HasCallBack = *reinterpret_cast<uintptr_t*>(CallbackStart + 0x38);
    //    if (!HasCallBack) {
    //        lua_pushnil(L);
    //        return 1;
    //    }
    //
    //    uintptr_t CallBackStructure = *reinterpret_cast<uintptr_t*>(CallbackStart + 0x18);
    //    if (!CallBackStructure) {
    //        lua_pushnil(L);
    //        return 1;
    //    }
    //
    //    uintptr_t LiveThreadRefs = *reinterpret_cast<uintptr_t*>(CallBackStructure + 0x38);
    //    if (!LiveThreadRefs) {
    //        lua_pushnil(L);
    //        return 1;
    //    }
    //
    //    uintptr_t LiveThreadRef = *reinterpret_cast<uintptr_t*>(LiveThreadRefs + 0x18);
    //    if (!LiveThreadRef) {
    //        lua_pushnil(L);
    //        return 1;
    //    }
    //
    //    int refID = *(int*)(LiveThreadRef + 0x34);
    //    if (!refID) {
    //        lua_pushnil(L);
    //        return 1;
    //    }
    //
    //    lua_getref(L, refID);
    //
    //    if (!lua_isfunction(L, -1)) {
    //        lua_pop(L, 1);
    //        lua_pushnil(L);
    //        return 1;
    //    }
    //
    //    return 1;
    //}

    int getinstanceaddress(lua_State* L)
    {
        //std::string type_name = luaL_typename(L, 1);
        //if (type_name != "Instance")
        //    luaL_typeerrorL(L, 1, "expected Instance");

        const auto raw_instance = *reinterpret_cast<uintptr_t*>(lua_touserdata(L, 1));

        char buffer[32];
        sprintf_s(buffer, sizeof(buffer), obfuscate("0x%llx").decrypt().c_str(), raw_instance);

        lua_pushstring(L, buffer);
        return 1;
    }

    int getscriptthread(lua_State* L)
    {
        luaL_checktype(L, 1, LUA_TUSERDATA);

        std::string UserdataTypeName = luaL_typename(L, 1);
        if (UserdataTypeName != obfuscate("Instance").decrypt().c_str())
            luaL_typeerrorL(L, 1, obfuscate("Instance").decrypt().c_str());

        const auto Script = *static_cast<uintptr_t*>(lua_touserdata(L, 1));

        lua_State* ScriptThread = nullptr;

        for (lua_Page* Current = L->global->allgcopages; Current;)
        {
            if (ScriptThread) {
                break;
            }

            lua_Page* Next = Current->listnext;

            char* Start;
            char* End;
            int BusyBlocks;
            int BlockSize;
            luaM_getpagewalkinfo(Current, &Start, &End, &BusyBlocks, &BlockSize);

            for (char* Position = Start; Position != End; Position += BlockSize)
            {
                const auto gco = reinterpret_cast<GCObject*>(Position);

                if (!gco) {
                    continue;
                }

                if (isdead(L->global, gco)) {
                    continue;
                }

                // skip through objects that are not LUA_TTHREAD
                if (gco->gch.tt != LUA_TTHREAD) {
                    continue;
                }

                // get thread only if it is a LUA_TTHREAD
                const auto thread = reinterpret_cast<lua_State*>(Position);

                // skip through empty scripts in certain threads
                if (thread->userdata->script.expired())
                    continue;

                // compare the script thread to our script and if it is the same then ggs we got the thread
                if (reinterpret_cast<uintptr_t>(thread->userdata->script.lock().get()) == Script) {
                    ScriptThread = thread;
                    break;
                }
            }

            if (ScriptThread) {
                break;
            }

            Current = Next;
        }

        char buf[32];
        sprintf_s(buf, sizeof(buf), obfuscate("0x%llx").decrypt().c_str(), ScriptThread);

        lua_pushstring(L, buf);
        return 1;
    }

    void Load(lua_State* L)
    {
        globals::RegisterGlobal(L, envobfuscate("gethui").decrypt().c_str(), gethui);
        globals::RegisterGlobal(L, envobfuscate("gethiddenui").decrypt().c_str(), gethui);
        globals::RegisterGlobal(L, envobfuscate("gethiddenuserinterface").decrypt().c_str(), gethui);
        globals::RegisterGlobal(L, envobfuscate("get_hidden_gui").decrypt().c_str(), gethui);

        globals::RegisterGlobal(L, envobfuscate("getinstances").decrypt().c_str(), getinstances);
        globals::RegisterGlobal(L, envobfuscate("getnilinstances").decrypt().c_str(), getnilinstances);

        globals::RegisterGlobal(L, envobfuscate("firetouchinterest").decrypt().c_str(), firetouchinterest);
        globals::RegisterGlobal(L, envobfuscate("firetouchtransmitter").decrypt().c_str(), firetouchinterest);

        globals::RegisterGlobal(L, envobfuscate("fireproximityprompt").decrypt().c_str(), fireproximityprompt);

        globals::RegisterGlobal(L, envobfuscate("fireclickdetector").decrypt().c_str(), fireclickdetector);

        globals::RegisterGlobal(L, envobfuscate("getinstanceaddress").decrypt().c_str(), getinstanceaddress);
        globals::RegisterGlobal(L, envobfuscate("getscriptthreadaddress").decrypt().c_str(), getscriptthread);

        // has debug messages
        //RegisterGlobal(L, "getcallbackvalue", getcallbackvalue);
        //RegisterGlobal(L, "getcallbackmember", getcallbackvalue);

        //globals::RegisterGlobal(L, envobfuscate("isscriptable").decrypt().c_str(), isscriptable);
        //globals::RegisterGlobal(L, envobfuscate("setscriptable").decrypt().c_str(), setscriptable);

        //RegisterGlobal(L, "gethiddenproperty", gethiddenproperty);
        //RegisterGlobal(L, "sethiddenproperty", sethiddenproperty);

        //RegisterGlobal(L, "isnetworkowner", isnetworkowner);
    }
}