#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <Windows.h>

struct lua_State;
struct YieldState;
struct YieldingLuaThread;

#define rebase(x) (x + reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr)))

struct LookupResult
{
    std::uint32_t index;
    std::uint8_t missing;
    std::uint8_t reserved[3];
};

namespace RBX
{
    namespace reflection { // ud rbxstu pasta
        enum ReflectionType : uint32_t
        {
            ReflectionType_Void = 0x0,
            ReflectionType_Bool = 0x1,
            ReflectionType_Int = 0x2,
            ReflectionType_Int64 = 0x3,
            ReflectionType_Float = 0x4,
            ReflectionType_Double = 0x5,
            ReflectionType_String = 0x6,
            ReflectionType_ProtectedString = 0x7,
            ReflectionType_Instance = 0x8,
            ReflectionType_Instances = 0x9,
            ReflectionType_Ray = 0xa,
            ReflectionType_Vector2 = 0xb,
            ReflectionType_Vector3 = 0xc,
            ReflectionType_Vector2Int16 = 0xd,
            ReflectionType_Vector3Int16 = 0xe,
            ReflectionType_Rect2d = 0xf,
            ReflectionType_CoordinateFrame = 0x10,
            ReflectionType_Color3 = 0x11,
            ReflectionType_Color3uint8 = 0x12,
            ReflectionType_UDim = 0x13,
            ReflectionType_UDim2 = 0x14,
            ReflectionType_Faces = 0x15,
            ReflectionType_Axes = 0x16,
            ReflectionType_Region3 = 0x17,
            ReflectionType_Region3Int16 = 0x18,
            ReflectionType_CellId = 0x19,
            ReflectionType_GuidData = 0x1a,
            ReflectionType_PhysicalProperties = 0x1b,
            ReflectionType_BrickColor = 0x1c,
            ReflectionType_SystemAddress = 0x1d,
            ReflectionType_BinaryString = 0x1e,
            ReflectionType_Surface = 0x1f,
            ReflectionType_CollectionHandle = 0x20,
            ReflectionType_Enum = 0x21,
            ReflectionType_Property = 0x22,
            ReflectionType_Tuple = 0x23,
            ReflectionType_ValueArray = 0x24,
            ReflectionType_ValueTable = 0x25,
            ReflectionType_ValueMap = 0x26,
            ReflectionType_Variant = 0x27,
            ReflectionType_GenericFunction = 0x28,
            ReflectionType_WeakFunctionRef = 0x29,
            ReflectionType_ColorSequence = 0x2a,
            ReflectionType_ColorSequenceKeypoint = 0x2b,
            ReflectionType_NumberRange = 0x2c,
            ReflectionType_NumberSequence = 0x2d,
            ReflectionType_NumberSequenceKeypoint = 0x2e,
            ReflectionType_InputObject = 0x2f,
            ReflectionType_Connection = 0x30,
            ReflectionType_ContentId = 0x31,
            ReflectionType_DescribedBase = 0x32,
            ReflectionType_RefType = 0x33,
            ReflectionType_QFont = 0x34,
            ReflectionType_QDir = 0x35,
            ReflectionType_EventInstance = 0x36,
            ReflectionType_TweenInfo = 0x37,
            ReflectionType_DockWidgetPluginGuiInfo = 0x38,
            ReflectionType_PluginDrag = 0x39,
            ReflectionType_Random = 0x3a,
            ReflectionType_PathWaypoint = 0x3b,
            ReflectionType_FloatCurveKey = 0x3c,
            ReflectionType_RotationCurveKey = 0x3d,
            ReflectionType_ValueCurveKey = 0x3e,
            ReflectionType_SharedString = 0x3f,
            ReflectionType_DateTime = 0x40,
            ReflectionType_RaycastParams = 0x41,
            ReflectionType_RaycastResult = 0x42,
            ReflectionType_OverlapParams = 0x43,
            ReflectionType_LazyTable = 0x44,
            ReflectionType_DebugTable = 0x45,
            ReflectionType_CatalogSearchParams = 0x46,
            ReflectionType_OptionalCoordinateFrame = 0x47,
            ReflectionType_CSGPropertyData = 0x48,
            ReflectionType_UniqueId = 0x49,
            ReflectionType_Font = 0x4a,
            ReflectionType_SharedTable = 0x4b,
            ReflectionType_SharedTableIterator = 0x4c,
            ReflectionType_AnimationMask = 0x4d,
            ReflectionType_AnimationPose = 0x4e,
            ReflectionType_ClipEvaluator = 0x4f,
            ReflectionType_OpenCloudModel = 0x50,
            ReflectionType_RemoteInstance = 0x51,
            ReflectionType_SecurityCapabilities = 0x52,
            ReflectionType_ArticulatedJoint = 0x53,
            ReflectionType_AnimationContext = 0x54,
            ReflectionType_Secret = 0x55,
            ReflectionType_Buffer = 0x56,
            ReflectionType_Path2DControlPoint = 0x57,
            ReflectionType_ReplicationPV = 0x58,
            ReflectionType_FacsReplicationData = 0x59,
            ReflectionType_AnimationMaskModifier = 0x5a,
            ReflectionType_Content = 0x5b,
            ReflectionType_NetAssetHandle = 0x5c,
            ReflectionType_NetAssetRef = 0x5d,
            ReflectionType_Object = 0x5e,
            ReflectionType_AdReward = 0x5f,
            ReflectionType_AssetContentMap = 0x60,
            ReflectionType_SlimReplicationData = 0x61,
            ReflectionType_User = 0x62,
            ReflectionType_Max = 0x63,
        };
    }

    struct type_holder_t
    {
        void(*construct)(const char*, char*);
        void(*move_construct)(char*, char*);
        void(*destruct)(char*);
    };

    struct rbx_type_t {
        uintptr_t* VFTable;

        std::string* Name; // 0x8

        uintptr_t _pad0[0x4];

        int TypeID; // 0x30

        uintptr_t _pad1[0x2];
    };

    struct variant_t
    {
        struct storage_t
        {
            const type_holder_t* holder;
            const char data[64];
        };

        const rbx_type_t* _type;
        variant_t::storage_t value;
    };


    enum event_target_inclusion : std::int32_t
    {
        only_target = 0x0,
        exclude_target = 0x1,
    };


    struct shared_string_t {
        char pad_0[0x10];
        std::string content;
    };

    struct system_address_t {
        struct peerid {
            unsigned int peer_id;
        };

        peerid remote_id;
    };

    struct remoteevent_invocation_targetoptions_t
    {
        const system_address_t* target;
        event_target_inclusion isExcludeTarget;
    };


    enum DescriptorType : int
    {
        DescriptorType_Property = 0x0,
        DescriptorType_Event = 0x1,
        DescriptorType_Function = 0x2,
        DescriptorType_YieldFunction = 0x3,
        DescriptorType_Callback = 0x4,
    };

    struct YieldState
    {
        uintptr_t State; // 0x0
        uintptr_t TimeUsed; // 0x8
        uintptr_t Useless; // 0x10
    };

    struct LiveLuaRef
    {
        char Pad0[0x28];
        lua_State* L; // 0x28
        int ThreadRefID; // 0x30
        int FunctionRefID; // 0x34
    };

    enum FastVarType : __int32
    {
        FASTVARTYPE_INVALID = 0x0,
        FASTVARTYPE_STATIC = 0x1,
        FASTVARTYPE_DYNAMIC = 0x2,
        FASTVARTYPE_SYNC = 0x4,
        FASTVARTYPE_AB_NEWUSERS = 0x8,
        FASTVARTYPE_AB_NEWSTUDIOUSERS = 0x10,
        FASTVARTYPE_AB_ALLUSERS = 0x20,
        FASTVARTYPE_LOCAL_LOCKED = 0x40,
        FASTVARTYPE_ANY = 0x7F,
    };


};

namespace Offsets
{
    // FILL: code addresses need runtime dump from decrypted .text
    const uintptr_t Print = rebase(0x1D4F3E0);                  // Udness merged
    const uintptr_t OpcodeLookupTable = rebase(0x76A9B20);     // Udness — runtime opcode permutation table
    const uintptr_t ScriptContextResume = rebase(0x207BFB0);   // Udness merged
    const uintptr_t GetLuaStateForInstance = rebase(0x1FACE60); // Udness merged (GetVm)
    const uintptr_t LuaVMLoad = rebase(0x1FA1560);             // Udness — LuaVM_Load
    inline uint64_t luaD_throw = rebase(0x244A3F0);             // Udness — luaD_throw

    const uintptr_t TaskDefer = rebase(0x213C800);              // Udness merged

    const uintptr_t GetCurrentThreadId = rebase(0x8840);        // Udness — GetTlsBlob

    const uintptr_t GetIdentity = rebase(0x8840);               // Udness — same TLS blob accessor
    const uintptr_t IdentityPtr = rebase(0x8920778);          // dihh/offsets.h — TLS identity pointer

    const uintptr_t GetCurrentState = rebase(0x0);              // not in Udness — field offset VmState=0x210
    const uintptr_t GetVMState = rebase(0x1FACE60);             // Udness — same as GetLuaStateForInstance

    const uintptr_t TaskSchedulerPointer = rebase(0x9AAE938);   // Udness — global pointer in .data
    const uintptr_t MaxFPS = 0xB0;
    const uintptr_t JobEnd = 0xd0;
    const uintptr_t JobName = 0x18;
    const uintptr_t JobStart = 0xc8;
    const uintptr_t RenderJobToRenderView = 0x1E0;  // Udness
    const uintptr_t RenderViewToRobloxDevice = 0x8;
    const uintptr_t RobloxDeviceToSwapChain = 0xC8;

    namespace reflections
    {
        const uintptr_t CastArgs = rebase(0x1EFBC30);  // Udness — Signals::CastArgs / ReadVariant
    }

    namespace Signals
    {
        const uintptr_t FireTouchInterest = rebase(0x1527330);     // Udness
        const uintptr_t DisconnectConnect = rebase(0x1F6C6E0);  // Udness
    }

    namespace Flags
    {
        const uintptr_t FireMouseClick = rebase(0x4355DC0);       // Udness
        const uintptr_t FireRightMouseClick = rebase(0x4355F60); // Udness
        const uintptr_t FireMouseHoverEnter = rebase(0x4357330); // Udness
        const uintptr_t FireMouseHoverLeave = rebase(0x43574D0); // Udness
        const uintptr_t FireProximityPrompt = rebase(0x36E6440); // Udness
        const uintptr_t TaskSchedulerTargetFps = rebase(0x8568BD0); // Udness
    }

    namespace Luau
    {
        const uintptr_t Luau_Execute = rebase(0x247A490);    // offsets.h / verified live (handles singlestep + native + jumps to 0x247ACD0)
        const uintptr_t LuaO_NilObject = rebase(0x6AE6FB8); // Udness
        const uintptr_t LuaH_DummyNode = rebase(0x6AE6E70); // Udness
    }

    namespace DataModel
    {
        inline constexpr uintptr_t PlaceId = 0x1A8;  // Udness
        const uintptr_t Children = 0x70;
        const uintptr_t GameLoaded = 0x480;  // Udness
        const uintptr_t ScriptContext = 0x440;
        const uintptr_t FakeDataModelToDataModel = 0x1F8;  // Udness
        const uintptr_t FakeDataModelPointer = rebase(0x9B1EF88);   // Udness
    }

    namespace Extras
    {
        const uintptr_t KTable = rebase(0x88EFD30);  // Udness — Property::KTable

        const uintptr_t ByteCodeSize = 0x28;
        const uintptr_t ByteCodePointer = 0x18;
    }

    namespace ExtraSpace
    {
        const uintptr_t RequireBypass = 0xBE0;
        const uintptr_t ScriptContextToResume = 0xA60;
    }

    namespace Scripts
    {
        const uintptr_t LocalScriptByteCode = 0x178;  // Udness
        const uintptr_t ModuleScriptByteCode = 0x120;  // Udness
    }

    namespace InstanceBridge
    {
        const uintptr_t Push = rebase(0x1F91900);  // Udness — PushInstance
    }

    namespace ClassDescriptor
    {
        const uintptr_t HashLookup = rebase(0x1D8CEB0);   // Udness — Property::LookupByInternedKey
        const uintptr_t GetProperty = rebase(0x1D90050);  // Udness — Reflection::GetPropertyData
        const uintptr_t FindBucket = rebase(0x1D8CEB0);   // dihh 70bb79661b974de9
        const uintptr_t InternPropertyName = rebase(0x30808E0); // dihh
        const uintptr_t NameManagerPtr = rebase(0x8975CF8);     // dihh
        const uintptr_t OperatorDelete = rebase(0x4EC5090);     // dihh
        constexpr uintptr_t PropertyMapOffset = 0x1E8;
        constexpr uintptr_t BucketCapacity = 0x1EC;
        constexpr uintptr_t BucketMask = 0x1F0;
    }

    namespace Hooks
    {
        const uintptr_t TaskScheduler = rebase(0x9AAE938);  // Udness — same as TaskSchedulerPointer
        const uintptr_t JobStart = 0xC8;
        const uintptr_t JobEnd = 0xD0;
        const uintptr_t JobTypeName = 0x108;
    }

    namespace Capabilities
    {
        const uintptr_t GetCapabilities = rebase(0x1D8EB40);  // Udness
        const uintptr_t Capabilities = 0x28;
    }

    namespace Actor
    {
        inline const uintptr_t WriteLock = 0x720;
        const uintptr_t ParallelFlag = 0x100;
        const uintptr_t Parent = 0x68;
        inline const uintptr_t ResumeFacet = 0x7E0;
        const uintptr_t TaskDesynchronize = rebase(0x0);  // not in Udness dump — parallel Luau specific
        const uintptr_t TaskSynchronize = rebase(0x0);   // not in Udness dump — parallel Luau specific
    }

    namespace WaitSlot {
        constexpr uintptr_t checkPointer = 0x10;
        constexpr uintptr_t connectionRefs = 0x38;
        constexpr uintptr_t connectionRefs2 = 0x40;
        constexpr uintptr_t connectionRefs3 = 0x50;
        constexpr uintptr_t threadRefContainer = 0x18;
        constexpr uintptr_t threadRefContainer2 = 0x8;
        constexpr uintptr_t threadRefContainer3 = 0x10;
        constexpr uintptr_t threadRef = 0x20;
    }

    namespace Signal {
        constexpr uintptr_t next = 0x10;
        constexpr uintptr_t enabled = 0x20;
        constexpr uintptr_t signalSlot = 0x30;
        constexpr uintptr_t signalSlotWrapper = 0x38;

        namespace SignalSlotWrapper {
            constexpr uintptr_t Ptr = 0x10;
            constexpr uintptr_t secondPtr = 0x18;
            constexpr uintptr_t thirdPtr = 0x38;
        }

        namespace SignalSlot {
            constexpr uintptr_t isOnce = 0xB5;
            constexpr uintptr_t SignalRefs = 0x70;
            namespace Refs {
                constexpr uintptr_t luaThread = 0x8;
                constexpr uintptr_t luaThreadRefId = 0x10;
                constexpr uintptr_t functionRefId = 0x14;
            }
        }
    }

    namespace connection
    {
        const uintptr_t next = 0x10;
        const uintptr_t enabled = 0x20;
        const uintptr_t slot_wrapper = 0x30;
        const uintptr_t slot_wrapper_self = 0x38;
    }

    namespace slot_wrapper
    {
        const uintptr_t weak_object_ref = 0x68;
        const uintptr_t weak_object_ref_fallback = 0x90;
        const uintptr_t weak_object_ref_legacy = 0x48;
        const uintptr_t thread = 0x28;
        const uintptr_t function_id = 0x34;
    }

    namespace signal_slot
    {
        const uintptr_t is_once = 0xB5;
        const uintptr_t once_fired = 0xB6;
    }

    namespace RemoteEvent
    {
        constexpr uintptr_t OwningInstance = 0x18;
        constexpr uintptr_t SignatureFromDescriptor = 0x60;
        constexpr uintptr_t SignatureTypesStart = 0x8;
        constexpr uintptr_t SignatureTypeStride = 0x70;
    }

    namespace Instance
    {
        const uintptr_t PropertyDescriptorBitFlags = 0xB4;
        const uintptr_t PropertyHashTable = 0x250;
        const uintptr_t Scriptable = 0x90;
        const uintptr_t Properties = 0x1E8;
        const uintptr_t PropertiesLegacy = 0x28;
        const uintptr_t PropertyTypeInfo = 0x70;
        const uintptr_t PropertyGetSet = 0xB8;
        const uintptr_t GetSetVftGetter = 0x18;
        const uintptr_t GetSetVftSetter = 0x20;
        const uintptr_t TypeInfoNum = 0x30;
        const uintptr_t ScriptableMask = 0x10;
        const uintptr_t ClassDescriptor = 0x18;
        const uintptr_t ClassName = 0x8;
        const uintptr_t Primitive = 0x178;
        const uintptr_t Overlap = 0x200;
        inline constexpr uintptr_t Name = 0x68;
        inline constexpr uintptr_t Parent = 0x60;

        namespace CallbackDesc
        {
            constexpr uintptr_t InstanceOffset = 0x88;
        }
        namespace CallbackChain
        {
            constexpr uintptr_t HolderObject = 0x0;
            constexpr uintptr_t CaptureObject = 0x10;
            constexpr uintptr_t CaptureContext = 0x0;
            constexpr uintptr_t ContextLiveRef = 0x10;
            constexpr uintptr_t LiveRefThread = 0x28;
            constexpr uintptr_t LiveRefValueRef = 0x34;
        }
    }

    namespace VisualEngine {
        inline constexpr uintptr_t FakeDataModel = 0xAF0;
        inline constexpr uintptr_t Pointer = 0x8D17838;
    }
}

namespace Bytecode
{
    inline constexpr uintptr_t Pointer = 0x18;
    inline constexpr uintptr_t Size = 0x28;
    inline constexpr uintptr_t LocalScriptByteCode = 0x178;  // Udness
    inline constexpr uintptr_t ModuleScriptByteCode = 0x120;  // Udness

}

namespace type
{
    enum type : int
    {
        message = 0,
        info = 1,
        warn = 2,
        error = 3
    };

    using print = uintptr_t(*)(type, const char*);
    using luavmload = int(__fastcall*)(lua_State* thread, void* bytecode, const char* chunkname, int env);
    using fireclick = void(__fastcall*)(void* clickdetector, float distance, void* player);
    using firehover = void(__fastcall*)(void* clickdetector, void* player);
    using getproperty = uintptr_t(*)(uintptr_t, uintptr_t*);
    using hashlookup = uintptr_t(*)(const char*);
    using taskdefer = int(__fastcall*)(lua_State*);
    using luadthrow = void(__fastcall*)(lua_State*, int);
    using luauexecute = void(__fastcall*)(lua_State*);
    using getluastate = lua_State * (__fastcall*)(uint64_t, uint64_t*, uint64_t*);
    using scriptcontextresume = uint64_t(__fastcall*)(uint64_t, YieldState*, YieldingLuaThread**, uint32_t, uint8_t, uint64_t);
    using firetouchinterest = void(__fastcall*)(uintptr_t, uintptr_t, uintptr_t, bool, bool);

    using PushInstanceVoid_t = void(__fastcall*)(lua_State* L, void* instance);
    using PushInstanceWeakPtr_t = void(__fastcall*)(lua_State* state, std::weak_ptr<uintptr_t> instance);
    using PushInstanceSharedPtr_t = void(__fastcall*)(lua_State* state, std::shared_ptr<uintptr_t*> instance);
    using PushInstancePtr_t = void(__fastcall*)(lua_State* state, uintptr_t instance);

    using castargs = uintptr_t(__fastcall*)(lua_State*, int, void*, bool, int);
    using getcapabilities = __int64(__fastcall*)(int*);
    using fireproximityprompt = void(__thiscall*)(uintptr_t);
    using disconnectconnection = void(__fastcall*)(uintptr_t*);
    using TGetCurrentThreadId = int(__fastcall*)();

    using GetIdentity_t = uintptr_t(__fastcall*)(uintptr_t, int);

    using TGetVMState = uintptr_t(__fastcall*)(uintptr_t ModuleScript, lua_State* thread);
    using TGetCurrentState = int(__fastcall*)(uintptr_t VMState);
}

namespace Roblox
{
    inline auto LuaD_Throw = reinterpret_cast<type::luadthrow>(Offsets::luaD_throw);
    inline uintptr_t* KTable = reinterpret_cast<uintptr_t*>(Offsets::Extras::KTable);
    inline auto Print = reinterpret_cast<type::print>(Offsets::Print);
    inline auto Luau_Execute = reinterpret_cast<type::luauexecute>(Offsets::Luau::Luau_Execute);
    inline auto GetLuaStateForInstance = reinterpret_cast<type::getluastate>(Offsets::GetLuaStateForInstance);
    inline auto ScriptContextResume = reinterpret_cast<type::scriptcontextresume>(Offsets::ScriptContextResume);

    inline auto LuaVMLoad = reinterpret_cast<type::luavmload>(Offsets::LuaVMLoad);

    namespace Signal
    {
        inline auto FireTouchInterest = reinterpret_cast<type::firetouchinterest>(Offsets::Signals::FireTouchInterest);
    }

    inline auto FireMouseClick = reinterpret_cast<type::fireclick>(Offsets::Flags::FireMouseClick);
    inline auto FireRightMouseClick = reinterpret_cast<type::fireclick>(Offsets::Flags::FireRightMouseClick);

    inline auto FireMouseHover = reinterpret_cast<type::firehover>(Offsets::Flags::FireMouseHoverEnter);
    inline auto FireMouseHoverLeave = reinterpret_cast<type::firehover>(Offsets::Flags::FireMouseHoverLeave);

    inline auto CastArgs = reinterpret_cast<type::castargs>(Offsets::reflections::CastArgs);
    inline auto GetCapabilities = reinterpret_cast<type::getcapabilities>(Offsets::Capabilities::GetCapabilities);

    inline auto FireProximityPrompt = reinterpret_cast<type::fireproximityprompt>(Offsets::Flags::FireProximityPrompt);
    inline auto FireTouchInterest = reinterpret_cast<type::firetouchinterest>(Offsets::Signals::FireTouchInterest);

    inline auto PushInstanceVoid = reinterpret_cast<type::PushInstanceVoid_t>(Offsets::InstanceBridge::Push);
    inline auto PushInstanceWeakPtr = reinterpret_cast<type::PushInstanceWeakPtr_t>(Offsets::InstanceBridge::Push);
    inline auto PushInstanceSharedPtr = reinterpret_cast<type::PushInstanceSharedPtr_t>(Offsets::InstanceBridge::Push);
    inline auto PushInstancePtr = reinterpret_cast<type::PushInstancePtr_t>(Offsets::InstanceBridge::Push);
    inline auto PushInstance = reinterpret_cast<void(__fastcall*)(lua_State*, void*)>(Offsets::InstanceBridge::Push);

    using InternT = std::uintptr_t(__fastcall*)(std::uintptr_t, const char*);
    using FindBucketT = LookupResult*(__fastcall*)(std::uintptr_t, LookupResult*, const std::uintptr_t*, std::uint32_t);
    inline std::uintptr_t InternName(const char* name)
    {
        const auto fn = reinterpret_cast<InternT>(Offsets::ClassDescriptor::InternPropertyName);
        const auto manager = *reinterpret_cast<const std::uintptr_t*>(Offsets::ClassDescriptor::NameManagerPtr);
        return (manager && name) ? fn(manager, name) : 0;
    }
    inline LookupResult* FindBucket(std::uintptr_t table, LookupResult* output, const std::uintptr_t* key, std::uint32_t mode)
    {
        const auto fn = reinterpret_cast<FindBucketT>(Offsets::ClassDescriptor::FindBucket);
        return fn(table, output, key, mode);
    }

    inline auto DisconnectConnection = reinterpret_cast<type::disconnectconnection>(Offsets::Signals::DisconnectConnect);

    inline auto GetProperty = reinterpret_cast<type::getproperty>(Offsets::ClassDescriptor::GetProperty);
    inline auto HashLookup = reinterpret_cast<type::hashlookup>(Offsets::ClassDescriptor::HashLookup);

    inline auto TaskDefer = reinterpret_cast<type::taskdefer>(Offsets::TaskDefer);

    inline auto GetCurrentThreadId = reinterpret_cast<type::TGetCurrentThreadId>(Offsets::GetCurrentThreadId);

    inline uintptr_t GetIdentity() {
        uintptr_t idPtr = *reinterpret_cast<uintptr_t*>(Offsets::IdentityPtr);
        if (!idPtr || idPtr > 0xFFFFFFFFFFFFULL) return 0;
        return reinterpret_cast<type::GetIdentity_t>(Offsets::GetIdentity)(idPtr, 1);
    }

    inline auto GetVMState = reinterpret_cast<type::TGetVMState>(Offsets::GetVMState);
    inline auto GetCurrentState = reinterpret_cast<type::TGetCurrentState>(Offsets::GetCurrentState);
    inline std::uintptr_t* create_moduleptr(std::uintptr_t* a, std::uintptr_t* b)
    {
        std::uintptr_t v1;

        v1 = *b;
        a[1] = b[1];
        *a = v1;

        return a;
    }
}