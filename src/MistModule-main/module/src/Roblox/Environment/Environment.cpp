#include <include.hpp>

#include <Environment/Libs/http.hpp>
#include <Environment/Libs/Misc.hpp>
#include <Environment/Libs/WebSocket.hpp>
#include <Environment/Libs/FileSystem.hpp>
#include <Environment/Libs/Cache.hpp>
#include <Environment/Libs/Script.hpp>
#include <Environment/Libs/Metatable.hpp>
#include <Environment/Libs/Closure.hpp>
#include <Environment/Libs/Crypt.hpp>
#include <Environment/Libs/Debug.hpp>
#include <Environment/Libs/Console.hpp>
#include <Environment/Libs/Input.hpp>
#include <Environment/Libs/Instance.hpp>
#include <Environment/Libs/Reflection.hpp>
#include <Environment/Libs/Signals.hpp>

namespace Environment
{
	static __int64 old_namecall;
	static __int64 old_index;
	static __int64 old_newindex;

	std::string to_lower(std::string_view s)
	{
		std::string r;
		r.reserve(s.size());
		for (unsigned char c : s) r.push_back((char)std::tolower(c));
		return r;
	}

	std::vector<std::string> dangerous_functions =
	{
		obfuscate("openvideosfolder").decrypt().c_str(), obfuscate("openscreenshotsfolder").decrypt().c_str(), obfuscate("getrobuxbalance").decrypt().c_str(), obfuscate("performpurchase").decrypt().c_str(),
		obfuscate("promptbundlepurchase").decrypt().c_str(), obfuscate("promptnativepurchase").decrypt().c_str(), obfuscate("promptproductpurchase").decrypt().c_str(), obfuscate("promptpurchase").decrypt().c_str(),
		obfuscate("promptthirdpartypurchase").decrypt().c_str(), obfuscate("publish").decrypt().c_str(), obfuscate("getmessageid").decrypt().c_str(), obfuscate("openbrowserwindow").decrypt().c_str(),
		obfuscate("requestinternal").decrypt().c_str(), obfuscate("executejavascript").decrypt().c_str(), obfuscate("togglerecording").decrypt().c_str(), obfuscate("takescreenshot").decrypt().c_str(),
		obfuscate("httprequestasync").decrypt().c_str(), obfuscate("getlast").decrypt().c_str(), obfuscate("sendcommand").decrypt().c_str(), obfuscate("getasync").decrypt().c_str(), obfuscate("getasyncfullurl").decrypt().c_str(),
		obfuscate("requestasync").decrypt().c_str(), obfuscate("makerequest").decrypt().c_str(), obfuscate("postasync").decrypt().c_str(), obfuscate("httppost").decrypt().c_str(), obfuscate("postasyncfullurl").decrypt().c_str(),
		obfuscate("performpurchasev2").decrypt().c_str(), obfuscate("promptgamepasspurchase").decrypt().c_str(), obfuscate("promptrobloxpurchase").decrypt().c_str(),
		obfuscate("opennativeoverlay").decrypt().c_str(), obfuscate("addcorescriptlocal").decrypt().c_str(), obfuscate("emithybridevent").decrypt().c_str(), obfuscate("returntojavascript").decrypt().c_str(),
		obfuscate("call").decrypt().c_str(), obfuscate("openurl").decrypt().c_str(), obfuscate("savescriptprofilingdata").decrypt().c_str(), obfuscate("getprotocolmethodrequestmessageid").decrypt().c_str(),
		obfuscate("getprotocolmethodresponsemessageid").decrypt().c_str(), obfuscate("publishprotocolmethodrequest").decrypt().c_str(),
		obfuscate("publishprotocolmethodresponse").decrypt().c_str(), obfuscate("subscribe").decrypt().c_str(), obfuscate("subscribetoprotocolmethodrequest").decrypt().c_str(),
		obfuscate("subscribetoprotocolmethodresponse").decrypt().c_str(), obfuscate("promptnativepurchasewithlocalplayer").decrypt().c_str(),
		obfuscate("promptcollectiblespurchase").decrypt().c_str(), obfuscate("performbulkpurchase").decrypt().c_str(), obfuscate("performcancelsubscription").decrypt().c_str(),
		obfuscate("performsubscriptionpurchase").decrypt().c_str(), obfuscate("performsubscriptionpurchasev2").decrypt().c_str(),
		obfuscate("preparecollectiblespurchase").decrypt().c_str(), obfuscate("promptbulkpurchase").decrypt().c_str(), obfuscate("promptcancelsubscription").decrypt().c_str(),
		obfuscate("promptpremiumpurchase").decrypt().c_str(), obfuscate("promptsubscriptionpurchase").decrypt().c_str(), obfuscate("openwechatauthwindow").decrypt().c_str(),
		obfuscate("requestlimitedasync").decrypt().c_str(), obfuscate("capturescreenshot").decrypt().c_str(), obfuscate("createpostasync").decrypt().c_str(),
		obfuscate("deletecapture").decrypt().c_str(), obfuscate("deletecapturesasync").decrypt().c_str(), obfuscate("getcapturefilepathasync").decrypt().c_str(),
		obfuscate("savecapturetoexternalstorage").decrypt().c_str(), obfuscate("savecapturestoexternalstorageasync").decrypt().c_str(),
		obfuscate("getcaptureuploaddataasync").decrypt().c_str(), obfuscate("retrievecaptures").decrypt().c_str(), obfuscate("savescreenshotcapture").decrypt().c_str(),
		obfuscate("getcredentialsheaders").decrypt().c_str(), obfuscate("getdeviceintegritytoken").decrypt().c_str(), obfuscate("getdeviceintegritytokenyield").decrypt().c_str(),
		obfuscate("nopromptcreateoutfit").decrypt().c_str(), obfuscate("nopromptdeleteoutfit").decrypt().c_str(), obfuscate("nopromptrenameoutfit").decrypt().c_str(),
		obfuscate("nopromptsaveavatar").decrypt().c_str(), obfuscate("nopromptsaveavatarthumbnailcustomization").decrypt().c_str(), obfuscate("nopromptsetfavorite").decrypt().c_str(),
		obfuscate("nopromptupdateoutfit").decrypt().c_str(), obfuscate("performcreateoutfitwithdescription").decrypt().c_str(), obfuscate("performrenameoutfit").decrypt().c_str(),
		obfuscate("performsaveavatarwithdescription").decrypt().c_str(), obfuscate("performsetfavorite").decrypt().c_str(), obfuscate("performupdateoutfit").decrypt().c_str(),
		obfuscate("promptcreateoutfit").decrypt().c_str(), obfuscate("promptdeleteoutfit").decrypt().c_str(), obfuscate("promptrenameoutfit").decrypt().c_str(), obfuscate("promptsaveavatar").decrypt().c_str(),
		obfuscate("promptsetfavorite").decrypt().c_str(), obfuscate("promptupdateoutfit").decrypt().c_str(), obfuscate("promptimportfile").decrypt().c_str(), obfuscate("promptimportfiles").decrypt().c_str(),
		obfuscate("getusersubscriptionpaymenthistoryasync").decrypt().c_str(), obfuscate("getusersubscriptiondetailsinternalasync").decrypt().c_str(),
		obfuscate("callfunction").decrypt().c_str(), obfuscate("bindcoreactive").decrypt().c_str(), obfuscate("reportabuse").decrypt().c_str(), obfuscate("reportabusev3").decrypt().c_str(), obfuscate("reportchatabuse").decrypt().c_str(),
		obfuscate("getusersubscriptionstatusasync").decrypt().c_str(), obfuscate("getcapturesizeasync").decrypt().c_str(), obfuscate("getcapturestoragesizeasync").decrypt().c_str(),
		obfuscate("promptsavecapturestogallery").decrypt().c_str(), obfuscate("promptsharecapture").decrypt().c_str(), obfuscate("broadcastnotification").decrypt().c_str(), obfuscate("setpurchasepromptisshown").decrypt().c_str(),
		obfuscate("setallowinventoryreadaccess").decrypt().c_str(), obfuscate("promptallowinventoryreadaccess").decrypt().c_str(), obfuscate("signalcreateoutfitfailed").decrypt().c_str(),
		obfuscate("signalcreateoutfitpermissiondenied").decrypt().c_str(), obfuscate("signaldeleteoutfitfailed").decrypt().c_str(), obfuscate("signaldeleteoutfitpermissiondenied").decrypt().c_str(),
		obfuscate("signalrenameoutfitfailed").decrypt().c_str(), obfuscate("signalrenameoutfitpermissiondenied").decrypt().c_str(), obfuscate("signalsaveavatarpermissiondenied").decrypt().c_str(),
		obfuscate("signalsetfavoritefailed").decrypt().c_str(), obfuscate("signalsetfavoritepermissiondenied").decrypt().c_str(), obfuscate("signalupdateoutfitfailed").decrypt().c_str(),
		obfuscate("signalupdateoutfitpermissiondenied").decrypt().c_str(),
		obfuscate("detecturl").decrypt().c_str(), obfuscate("registerluaurl").decrypt().c_str(), obfuscate("startluaurldelivery").decrypt().c_str(), obfuscate("stopluaurldelivery").decrypt().c_str(), obfuscate("switchtosettingsapp").decrypt().c_str(),
		obfuscate("supportsswitchtosettingsapp").decrypt().c_str(), obfuscate("getlastluaurl").decrypt().c_str(), obfuscate("getandclearlastpendingurl").decrypt().c_str(), obfuscate("isurlregistered").decrypt().c_str(),
		obfuscate("getdeviceaccesstoken").decrypt().c_str(), obfuscate("getapiv1").decrypt().c_str(), obfuscate("invokeasync").decrypt().c_str(), obfuscate("registeropencloud").decrypt().c_str(), obfuscate("performdeleteoutfit").decrypt().c_str(),
		obfuscate("getlocalfilecontents").decrypt().c_str(), obfuscate("setbaseurl").decrypt().c_str(), obfuscate("fetchassetwithformat").decrypt().c_str(), obfuscate("registerugcvalidationfunction").decrypt().c_str(), obfuscate("performmanagedupdate").decrypt().c_str()
	};

	std::vector<std::string> dangerous_services =
	{
		obfuscate("accountservice").decrypt().c_str(), obfuscate("omnirecommendationsservice").decrypt().c_str(), obfuscate("messagebusservice").decrypt().c_str(),
		obfuscate("linkingservice").decrypt().c_str(), obfuscate("browserservice").decrypt().c_str(), obfuscate("opencloudservice").decrypt().c_str(), obfuscate("scriptprofilerservice").decrypt().c_str()
	};

	std::string toLower(const std::string& str) {
		std::string lowerStr = str;
		std::transform(lowerStr.begin(), lowerStr.end(), lowerStr.begin(), ::tolower);
		return lowerStr;
	}

	auto namecall_hook(lua_State* L) -> int
	{
		if (L->namecall && L->userdata && L->userdata->identity >= 3)
		{
			const char* data = L->namecall->data;

			for (int i = 0; i < dangerous_services.size(); i++) {
				if (toLower(data) == toLower(obfuscate("getservice").decrypt().c_str()) || toLower(data) == toLower(obfuscate("findservice").decrypt().c_str()) || toLower(data) == toLower(obfuscate("service").decrypt().c_str())) {
					auto ServiceName = luaL_checkstring(L, 2);

					if (toLower(ServiceName) == toLower(dangerous_services[i])) {
						luaL_error(L, obfuscate("Attempt to get a blocked service (%s)").decrypt().c_str(), ServiceName);
					}
				}
			}

			for (int i = 0; i < dangerous_functions.size(); i++) {
				if (toLower(data) == toLower(dangerous_functions[i])) {
					luaL_error(L, obfuscate("Attempt to call blocked function (%s)").decrypt().c_str(), data);
				}
			}
		}

		if (L->namecall && L->userdata && L->userdata->script.expired()) {
			const char* data = L->namecall->data;

			if (TaskScheduler::IsOurThread(L)) {
				if (!strcmp(data, obfuscate("HttpGet").decrypt().c_str()) || !strcmp(data, obfuscate("HttpGetAsync").decrypt().c_str()))
				{
					return Http::HttpGet(L);
				}

				if (!strcmp(data, obfuscate("GetObjects").decrypt().c_str()) || !strcmp(data, obfuscate("GetObjectsAsync").decrypt().c_str()))
				{
					return Misc::GetObjects(L);
				}
			}

			for (int i = 0; i < dangerous_services.size(); i++) {
				if (toLower(data) == toLower(obfuscate("getservice").decrypt().c_str()) || toLower(data) == toLower(obfuscate("findservice").decrypt().c_str()) || toLower(data) == toLower(obfuscate("service").decrypt().c_str())) {
					auto ServiceName = luaL_checkstring(L, 2);

					if (toLower(ServiceName) == toLower(dangerous_services[i])) {
						luaL_error(L, obfuscate("Attempt to get a blocked service (%s)").decrypt().c_str(), ServiceName);
					}
				}
			}

			for (int i = 0; i < dangerous_functions.size(); i++) {
				if (toLower(data) == toLower(dangerous_functions[i])) {
					luaL_error(L, obfuscate("Attempt to call blocked function (%s)").decrypt().c_str(), data);
				}
			}
		}

		return static_cast<int>(((__int64(__fastcall*)(__int64))old_namecall)((__int64)L));
	}

	auto index_hook(lua_State* L) -> int
	{
		if (lua_isstring(L, 2) && L->userdata && L->userdata->identity >= 3)
		{
			const char* data = luaL_checkstring(L, 2);

			for (int i = 0; i < dangerous_services.size(); i++) {
				if (toLower(data) == toLower(obfuscate("getservice").decrypt().c_str()) || toLower(data) == toLower(obfuscate("findservice").decrypt().c_str()) || toLower(data) == toLower(obfuscate("service").decrypt().c_str())) {
					auto ServiceName = luaL_checkstring(L, 2);

					if (toLower(ServiceName) == toLower(dangerous_services[i])) {
						luaL_error(L, obfuscate("Attempt to get a blocked service (%s)").decrypt().c_str(), ServiceName);
					}
				}
			}

			for (int i = 0; i < dangerous_functions.size(); i++) {
				if (toLower(data) == toLower(dangerous_functions[i])) {
					luaL_error(L, obfuscate("Attempt to call blocked function (%s)").decrypt().c_str(), data);
				}
			}
		}

		if (lua_isstring(L, 2) && L->userdata && TaskScheduler::IsOurThread(L))
		{
			const char* data = luaL_checkstring(L, 2);

			if (TaskScheduler::IsOurThread(L)) {
				if (!strcmp(data, obfuscate("HttpGet").decrypt().c_str()) || !strcmp(data, obfuscate("HttpGetAsync").decrypt().c_str()))
				{
					lua_getglobal(L, obfuscate("HttpGet").decrypt().c_str());
					return 1;
				}

				if (!strcmp(data, obfuscate("GetObjects").decrypt().c_str()) || !strcmp(data, obfuscate("GetObjectsAsync").decrypt().c_str()))
				{
					lua_getglobal(L, obfuscate("GetObjects").decrypt().c_str());
					return 1;
				}
			}

			for (int i = 0; i < dangerous_services.size(); i++) {
				if (toLower(data) == toLower(obfuscate("getservice").decrypt().c_str()) || toLower(data) == toLower(obfuscate("findservice").decrypt().c_str()) || toLower(data) == toLower(obfuscate("service").decrypt().c_str())) {
					auto ServiceName = luaL_checkstring(L, 2);

					if (toLower(ServiceName) == toLower(dangerous_services[i])) {
						luaL_error(L, obfuscate("Attempt to get a blocked service (%s)").decrypt().c_str(), ServiceName);
					}
				}
			}

			for (int i = 0; i < dangerous_functions.size(); i++) {
				if (toLower(data) == toLower(dangerous_functions[i])) {
					luaL_error(L, obfuscate("Attempt to call blocked function (%s)").decrypt().c_str(), data);
				}
			}

			if (Reflection::try_push_overridden_property(L, 1, data))
				return 1;

			Reflection::ScopedScriptable scoped(L, 1, data);
			return static_cast<int>(((__int64(__fastcall*)(__int64))old_index)((__int64)L));
		}

		return static_cast<int>(((__int64(__fastcall*)(__int64))old_index)((__int64)L));
	}

	static int newindex_hook(lua_State* L)
	{
		if (lua_isuserdata(L, 1) && lua_isstring(L, 2) && L->userdata && TaskScheduler::IsOurThread(L))
		{
			const char* key = lua_tostring(L, 2);
			if (lua_isfunction(L, 3))
				Reflection::TrackCallbackValue(L, 1, 2, 3);
			else if (lua_isnil(L, 3))
				Reflection::ClearTrackedCallback(L, 1, 2);

			Reflection::ScopedScriptable scoped(L, 1, key);
			return static_cast<int>(((__int64(__fastcall*)(__int64))old_newindex)((__int64)L));
		}

		return static_cast<int>(((__int64(__fastcall*)(__int64))old_newindex)((__int64)L));
	}

	void Hooks(lua_State* L)
	{
		lua_getglobal(L, obfuscate("game").decrypt().c_str());
		lua_getmetatable(L, -1);
		lua_getfield(L, -1, obfuscate("__namecall").decrypt().c_str());

		Closure* namecall = (Closure*)lua_topointer(L, -1);
		lua_CFunction namecall_f = namecall->c.f;
		old_namecall = (__int64)namecall_f;
		namecall->c.f = namecall_hook;

		lua_pop(L, 3);

		lua_getglobal(L, obfuscate("game").decrypt().c_str());
		lua_getmetatable(L, -1);
		lua_getfield(L, -1, obfuscate("__index").decrypt().c_str());

		Closure* index = (Closure*)lua_topointer(L, -1);
		lua_CFunction index_f = index->c.f;
		old_index = (__int64)index_f;
		index->c.f = index_hook;

		lua_pop(L, 3);

		lua_getglobal(L, obfuscate("game").decrypt().c_str());
		lua_getmetatable(L, -1);
		lua_getfield(L, -1, obfuscate("__newindex").decrypt().c_str());

		Closure* newindex = (Closure*)lua_topointer(L, -1);
		lua_CFunction newindex_f = newindex->c.f;
		old_newindex = (__int64)newindex_f;
		newindex->c.f = newindex_hook;

		lua_pop(L, 3);
	}

	struct InstanceFastPathInfo
	{
		int Tag = -1;
		void* Index = nullptr;
		void* NewIndex = nullptr;
		void* Namecall = nullptr;
		bool Cleared = false;
		unsigned long FaultCode = 0;
	};

	static void ClearInstanceFastPathsSeh(global_State* g, InstanceFastPathInfo* Info)
	{
		if (!g || Info->Tag < 0 || Info->Tag >= UTAG_INTERNAL_LIMIT)
			return;

		__try
		{
			auto& direct = g->udatadirect[Info->Tag];
			Info->Index = reinterpret_cast<void*>(direct.index);
			Info->NewIndex = reinterpret_cast<void*>(direct.newindex);
			Info->Namecall = reinterpret_cast<void*>(direct.namecall);
			direct.index = nullptr;
			direct.newindex = nullptr;
			direct.namecall = nullptr;
			Info->Cleared = true;
		}
		__except ((Info->FaultCode = GetExceptionCode()), EXCEPTION_EXECUTE_HANDLER)
		{
		}
	}

	static void ClearInstanceFastPaths(lua_State* L)
	{
		InstanceFastPathInfo info{};
		lua_getglobal(L, obfuscate("game").decrypt().c_str());
		info.Tag = lua_userdatatag(L, -1);
		lua_pop(L, 1);

		ClearInstanceFastPathsSeh(L->global, &info);
		if (info.FaultCode)
			MIST_WARN("ClearInstanceFastPaths faulted 0x%08lX (tag=%d)", info.FaultCode, info.Tag);
		else if (info.Cleared)
			MIST_INFO("ClearInstanceFastPaths cleared tag=%d index=%p newindex=%p namecall=%p",
				info.Tag, info.Index, info.NewIndex, info.Namecall);
	}

    void Load(lua_State* luaState)
    {
        MIST_SCOPE();

        {
            std::lock_guard<std::mutex> lock(globals::executionsMutex);
            globals::executions.clear();
            globals::NewCClosureVector.clear();
            globals::HookedFunctions.clear();
            globals::HookedMaxUpvalues.clear();
            globals::functionArray.clear();
            globals::CoreGuiRef = LUA_NOREF;
            globals::generation.fetch_add(1);
        }

        Reflection::ResetLibraryState();
        Signals::ResetLibraryState();

        luaL_sandboxthread(luaState);
        lua_newtable(luaState);
        lua_setglobal(luaState, obfuscate("_G").decrypt().c_str());
        Http::Load(luaState);
        Misc::Load(luaState);
		Websocket::Load(luaState);
        FileSystem::Load(luaState);
        Cache::Load(luaState);
        Script::Load(luaState);
		Metatable::Load(luaState);
		Crypt::Load(luaState);
		wow_Closure::Load(luaState);
		Debug::Load(luaState);
		ConsoleLib::Load(luaState);
		Input::Load(luaState);
		Instance::Load(luaState);
		Reflection::Load(luaState);
		Signals::Load(luaState);
        Hooks(luaState);
        ClearInstanceFastPaths(luaState);

        MIST_INFO("environment loaded, %zu functions registered", globals::functionArray.size());
    }
}