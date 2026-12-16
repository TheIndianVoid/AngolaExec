#pragma once
#include <include.hpp>

using namespace std::chrono_literals;

namespace TpHandler
{
    inline void ResetRuntimeSession()
    {
        globals::generation.fetch_add(1);
        globals::scriptContext = 0;
        globals::roblox = nullptr;
        globals::thread = nullptr;
        {
            std::lock_guard<std::mutex> lock(globals::executionsMutex);
            globals::executions.clear();
        }
        {
            std::lock_guard<std::mutex> lock(globals::yieldMutex);
            while (!globals::yields.empty())
                globals::yields.pop();
        }
    }

    inline void Load()
    {
        MIST_SCOPE();

        Communication::Initialize();

        std::thread([]
            {
                MIST_INFO("datamodel watch thread started");

                struct {
                    uintptr_t dataModel{};
                    uintptr_t placeId{};
                    int count{};
                    bool attached{};
                } state;

                while (true)
                {
                    std::this_thread::sleep_for(300ms);

                    __try
                    {
                        auto dataModel = TaskScheduler::GetDataModel();
                        if (!dataModel)
                        {
                            if (state.attached)
                                ResetRuntimeSession();
                            if (state.dataModel)
                                MIST_DEBUG("datamodel lost");
                            state = {};
                            continue;
                        }

                        const bool gameLoaded = *reinterpret_cast<const bool*>(dataModel + Offsets::DataModel::GameLoaded);
                        if (!gameLoaded)
                        {
                            if (state.attached)
                                ResetRuntimeSession();
                            state = {};
                            continue;
                        }

                        auto placeId = *reinterpret_cast<uintptr_t*>(dataModel + Offsets::DataModel::PlaceId);
                        if (!placeId)
                        {
                            if (state.attached)
                                ResetRuntimeSession();
                            state = {};
                            continue;
                        }

                        if (state.attached && (dataModel != state.dataModel || (state.placeId && placeId != state.placeId)))
                        {
                            MIST_INFO("datamodel/place changed; detaching");
                            ResetRuntimeSession();
                            state.attached = false;
                        }

                        state.count = dataModel == state.dataModel ? state.count + 1 : 0;

                        if (!state.attached && state.count >= 5)
                        {
                            MIST_INFO("datamodel 0x%llX stable, placeId %llu; attaching",
                                static_cast<unsigned long long>(dataModel),
                                static_cast<unsigned long long>(placeId));

                            globals::lastDataModel = dataModel;
                            state.attached = Scheduler::Load(dataModel);

                            if (state.attached)
                                MIST_INFO("attached successfully");
                            else
                                MIST_ERROR("attach failed; will retry");
                        }

                        state.dataModel = dataModel;
                        state.placeId = placeId;
                    }
                    __except (MIST_CRASH_FILTER())
                    {
                        MIST_ERROR("recovered from crash in datamodel watch; resetting state");
                        ResetRuntimeSession();
                        state = {};
                    }
                }
            }).detach();
    }
}
