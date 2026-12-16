#pragma once

#include <include.hpp>
#include <lstring.h>
#include <regex>

namespace wow_Closure {
	int loadstring(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TSTRING);

		const char* script = lua_tostring(L, 1);
		const std::string chunkName = luaL_optstring(L, 2, obfuscate("AngolaExec").decrypt().c_str());

		std::string bytecode = Scheduler::Compile(script);
		if (bytecode[0] == '\0' || bytecode.empty()) {
			const char* errorMessage = bytecode.c_str() + 1;

			lua_pushnil(L);
			lua_pushstring(L, errorMessage);
			return 2;
		}

		if (luau_load(L, chunkName.c_str(), bytecode.c_str(), bytecode.length(), 0) != LUA_OK) {
			lua_pushnil(L);
			lua_pushvalue(L, -2);
			return 2;
		}

		Closure* function = clvalue(luaA_toobject(L, -1));
		if (function and function->l.p) {
			TaskScheduler::SetProtoCapabilities(function->l.p, const_cast<uintptr_t*>(&maxCaps));
		}

		lua_setsafeenv(L, LUA_GLOBALSINDEX, false);
		return 1;
	}

	int checkcaller(lua_State* L)
	{
		lua_pushboolean(L, TaskScheduler::IsOurThread(L));
		return 1;
	}

	int iscclosure(lua_State* L)
	{
		lua_pushboolean(L, lua_iscfunction(L, 1));
		return 1;
	}

	int isluaclosure(lua_State* L)
	{
		lua_pushboolean(L, lua_isLfunction(L, 1));
		return 1;
	}

	int isexecutorclosure(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TFUNCTION);

		Closure* function = clvalue(luaA_toobject(L, 1));

		bool returnValue = false;

		if (lua_isLfunction(L, 1)) {
			returnValue = EnvUtils::IsOurProto(function->l.p);
		}
		else {
			for (int i = 0; i < globals::functionArray.size(); i++)
			{
				if (globals::functionArray[i] == function) {
					returnValue = true;
					break;
				}
			}
		}

		lua_pushboolean(L, returnValue);
		return 1;
	}

	int isnewcclosure(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TFUNCTION);

		Closure* func = clvalue(luaA_toobject(L, 1));

		bool is_newcc = globals::NewCClosureVector.find(func) != globals::NewCClosureVector.end();

		lua_pushboolean(L, is_newcc);
		return 1;
	}

	int comparefunctions(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TFUNCTION);
		luaL_checktype(L, 2, LUA_TFUNCTION);

		const auto Closure1 = clvalue(luaA_toobject(L, 1));
		const auto Closure2 = clvalue(luaA_toobject(L, 2));

		if (Closure1->isC && !Closure2->isC) {
			lua_pushboolean(L, false);
			return 1;
		}

		if (Closure1->isC and Closure2->isC) {
			lua_pushboolean(L, Closure1 == Closure2);
		}
		else {
			lua_pushboolean(L, Closure1->l.p == Closure2->l.p);
		}

		return 1;
	}

	int getscriptclosure(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TUSERDATA);

		void* ud = lua_touserdata(L, 1);
		uintptr_t Script = ud ? *reinterpret_cast<uintptr_t*>(ud) : 0;
		if (!Script) {
			lua_pushnil(L);
			return 1;
		}

		lua_getfield(L, 1, ("ClassName"));
		const char* ClassName = lua_isstring(L, -1) ? lua_tolstring(L, -1, nullptr) : nullptr;
		std::string cls = ClassName ? ClassName : "";
		lua_pop(L, 1);

		if (cls != "ModuleScript" && cls != "LocalScript" && cls != "Script" && cls != "CoreScript") {
			lua_pushnil(L);
			return 1;
		}

		std::string decoded = TaskScheduler::RequestBytecode(Script, false);
		if (decoded.empty()) {
			lua_pushnil(L);
			return 1;
		}

		struct alignas(16) BytecodeSpan { const char* data; size_t size; };
		const uint64_t magic = *reinterpret_cast<const uint64_t*>(rebase(0x6A8E320));
		std::string payload;
		payload.resize(sizeof(magic) + decoded.size());
		std::memcpy(payload.data(), &magic, sizeof(magic));
		std::memcpy(payload.data() + sizeof(magic), decoded.data(), decoded.size());
		BytecodeSpan span{ payload.data(), payload.size() };

		lua_State* Thread = lua_newthread(L);
		if (!Thread) {
			lua_pushnil(L);
			return 1;
		}
		int threadRef = lua_ref(L, -1);
		lua_pop(L, 1);

		luaL_sandboxthread(Thread);
		TaskScheduler::SetIdentity(Thread, 8);

		lua_pushvalue(L, 1);
		lua_xmove(L, Thread, 1);
		lua_setglobal(Thread, ("script"));

		int result = Roblox::LuaVMLoad(Thread, &span, ("AngolaExec"), 0);
		if (result != LUA_OK || !lua_isLfunction(Thread, -1)) {
			lua_settop(Thread, 0);
			lua_unref(L, threadRef);
			lua_pushnil(L);
			return 1;
		}

		Closure* cl = clvalue(luaA_toobject(Thread, -1));
		if (!cl || cl->isC || !cl->l.p) {
			lua_settop(Thread, 0);
			lua_unref(L, threadRef);
			lua_pushnil(L);
			return 1;
		}
		static uintptr_t gameScriptCaps = maxCaps;
		TaskScheduler::SetProtoCapabilities(cl->l.p, &gameScriptCaps);

		luaC_threadbarrier(L);
		lua_xmove(Thread, L, 1);
		lua_settop(Thread, 0);
		lua_unref(L, threadRef);

		return 1;
	}

	namespace ClosureUtils
	{
		enum closure_type {
			luaclosure,
			cclosure,
			newcclosure,
			unidentified
		};

		int FunctionCallHandler(lua_State* L)
		{
			// gets the function that was called
			auto FunctionCalled = curr_func(L);
			if (!FunctionCalled) {
				luaL_error(L, obfuscate("function called with invalid closure, error 1").decrypt().c_str());
			}

			// find the new c closure
			const auto Found = globals::NewCClosureVector.find(FunctionCalled);
			Closure* LuauClosure = Found != globals::NewCClosureVector.end() ? Found->second : nullptr;
			if (!LuauClosure) {
				luaL_error(L, obfuscate("function called with invalid closure, error 2").decrypt().c_str());
			}

			// push target closure and move below args
			const int nargs = lua_gettop(L);
			setclvalue(L, L->top, LuauClosure);
			incr_top(L);
			lua_insert(L, 1);

			int ReturnStatus = lua_pcall(L, nargs, LUA_MULTRET, 0);

			if (ReturnStatus != LUA_OK)
			{
				const char* message = lua_tostring(L, -1);
				if (!message) message = "error";
				lua_pop(L, 1);

				std::string error(message);

				// yield across C boundary fix
				if (error == obfuscate("attempt to yield across metamethod/C-call boundary").decrypt().c_str())
					return lua_yield(L, LUA_MULTRET);

				// remove chunkname
				static std::regex Regex(obfuscate(R"(.*"\]:(\d)*: )").decrypt().c_str(), std::regex::optimize | std::regex::icase);
				std::string ErrorMsg;
				if (std::regex_search(error, Regex))
					ErrorMsg = std::regex_replace(error, Regex, "");
				else
					ErrorMsg = error;

				// produce a clean error message
				std::regex FuhhFuhhFUhhFuhh(obfuscate(R"([^:]+:\d+:\s?)").decrypt().c_str());
				std::smatch match;
				if (std::regex_search(ErrorMsg, match, FuhhFuhhFUhhFuhh))
					ErrorMsg.erase(match.position(), match.length());

				// re throw new cleaned error
				lua_pushlstring(L, ErrorMsg.data(), ErrorMsg.size());
				lua_error(L);
				return 0;
			}

			// yield/break fixing
			if (L->status == LUA_YIELD || L->status == LUA_BREAK)
				return -1;

			// return values to luau
			return lua_gettop(L);
		}

		int FunctionCallHandlerNoYield(lua_State* L)
		{
			// gets the function that was called
			auto FunctionCalled = curr_func(L);
			if (!FunctionCalled) {
				luaL_error(L, obfuscate("function called with invalid closure, error 3").decrypt().c_str());
			}

			// find the new c closure
			const auto Found = globals::NewCClosureVector.find(FunctionCalled);
			Closure* LuauClosure = Found != globals::NewCClosureVector.end() ? Found->second : nullptr;
			if (!LuauClosure) {
				luaL_error(L, obfuscate("function called with invalid closure, error 4").decrypt().c_str());
			}

			// push new c closure
			setclvalue(L, L->top, LuauClosure);
			incr_top(L);

			// move the function to the index 1
			lua_insert(L, 1);

			// prepare call frame
			StkId func = L->base; // points to function slot
			L->ci->flags |= LUA_CALLINFO_HANDLE; // marks call was handled by C

			// prevent stack overflow + track c call depth
			L->baseCcalls++;

			// calls the function and accept any number of returns
			int ReturnStatus = luaD_pcall(
				L,
				[](lua_State* L, void* ud) {
					luaD_call(L, (StkId)ud, LUA_MULTRET); // calls the lua function at 2nd arg and allow any number of returns
				}, // c wrapper
				func, // the ud arg in luaD_call
				savestack(L, func), // saves stack position before the protected call
				0 // error handler function index
			);

			// restore c call count
			L->baseCcalls--;

			if (ReturnStatus == LUA_ERRRUN)
			{
				// get the error message
				const char* message = lua_tostring(L, -1);
				lua_pop(L, 1);

				std::string error(message);

				// yield across C boundary fix
				if (error == obfuscate("attempt to yield across metamethod/C-call boundary").decrypt().c_str())
					return lua_yield(L, 0);

				// remove chunkname
				static std::regex Regex(obfuscate(R"(.*"\]:(\d)*: )").decrypt().c_str(), std::regex::optimize | std::regex::icase);
				std::string ErrorMsg;
				if (std::regex_search(error, Regex))
					ErrorMsg = std::regex_replace(error, Regex, "");
				else
					ErrorMsg = error;

				// produce a clean error message
				std::regex FuhhFuhhFUhhFuhh(obfuscate(R"([^:]+:\d+:\s?)").decrypt().c_str());
				std::smatch match;
				if (std::regex_search(ErrorMsg, match, FuhhFuhhFUhhFuhh))
					ErrorMsg.erase(match.position(), match.length());

				// re throw new cleaned error
				lua_pushlstring(L, ErrorMsg.data(), ErrorMsg.size());
				lua_error(L);
				return 0;
			}

			// stack limit correction
			expandstacklimit(L, L->top);

			// yield/break fixing
			if (ReturnStatus == 0 and (L->status == LUA_YIELD or L->status == LUA_BREAK))
				return -1;

			// return values to luau
			return lua_gettop(L);
		}

		int FunctionContinuation(lua_State* L, int32_t Status)
		{
			if (Status != LUA_OK) {
				const char* ErrorMessage = lua_tostring(L, -1);
				lua_pop(L, 1);
				std::string error(ErrorMessage);

				if (error == obfuscate("attempt to yield across metamethod/C-call boundary").decrypt().c_str())
					return lua_yield(L, LUA_MULTRET);

				static std::regex Regex(obfuscate(R"(.*"\]:(\d)*: )").decrypt().c_str(), std::regex::optimize | std::regex::icase);
				std::string ErrorMsg;
				if (std::regex_search(error, Regex))
					ErrorMsg = std::regex_replace(error, Regex, "");
				else
					ErrorMsg = error;

				lua_pushlstring(L, ErrorMsg.data(), ErrorMsg.size());
				lua_error(L);
				return 0;
			}

			return lua_gettop(L);
		}

		closure_type GetClosureType(Closure* FunctionClosure)
		{
			if (!FunctionClosure)
				return closure_type::unidentified;

			if (!FunctionClosure->isC)
				return closure_type::luaclosure;

			if (FunctionClosure->c.f == FunctionCallHandler)
			{
				// get the newcclosure
				lua_CFunction realFunc = nullptr;
				auto it = globals::NewCClosureVector.find(const_cast<Closure*>(FunctionClosure));
				if (it != globals::NewCClosureVector.end()) {
					realFunc = it->second->c.f;
				}

				if (realFunc == FunctionCallHandler or realFunc == FunctionCallHandlerNoYield)
					return closure_type::newcclosure;
			}

			if (FunctionClosure->isC) {
				return closure_type::cclosure;
			}

			return closure_type::unidentified;
		}

		void MakeClosure(lua_State* L, Closure* functionClosure, const char* debugName = nullptr, int index = 1)
		{
			luaL_checktype(L, index, LUA_TFUNCTION);

			if (GetClosureType(functionClosure) == closure_type::newcclosure)
			{
				lua_pushvalue(L, index);

				if (debugName) {
					const auto cloned = lua_toclosure(L, -1);
					cloned->c.debugname = luaS_new(L, debugName);
					luaC_objbarrier(L, cloned, cloned->c.debugname);
				}

				return;
			}

			lua_ref(L, index);

			lua_pushcclosurek(L, FunctionCallHandler, nullptr, 0, FunctionContinuation);

			Closure* newCClosure = lua_toclosure(L, -1);

			if (debugName) {
				newCClosure->c.debugname = luaS_new(L, debugName);
				luaC_objbarrier(L, newCClosure, newCClosure->c.debugname);
			}

			globals::functionArray.push_back(newCClosure);

			newCClosure->isC = true;
			newCClosure->env = functionClosure->env;
			if (newCClosure->env)
				luaC_objbarrier(L, newCClosure, newCClosure->env);

			lua_ref(L, -1);

			globals::NewCClosureVector[newCClosure] = functionClosure;
		}
	}

	int newcclosure(lua_State* L)
	{
		luaL_checktype(L, 1, LUA_TFUNCTION);

		Closure* functionClosure = lua_toclosure(L, 1);

		const char* debugName = nullptr;
		if (lua_isstring(L, 2)) {
			debugName = lua_tostring(L, 2);
		}

		if (!functionClosure) {
			luaL_argerror(L, 1, obfuscate("failed to get function").decrypt().c_str());
		}

		if (functionClosure->isC) {
			lua_pushvalue(L, 1);

			if (debugName) {
				const auto cloned = lua_toclosure(L, -1);
				cloned->c.debugname = luaS_new(L, debugName);
				luaC_objbarrier(L, cloned, cloned->c.debugname);
			}
		}
		else {
			ClosureUtils::MakeClosure(L, functionClosure, debugName);
		}

		return 1;
	}

	int clonefunction(lua_State* L)
	{
		lua_check(L, 1);
		luaL_checktype(L, 1, LUA_TFUNCTION);

		auto closure = lua_toclosure(L, 1);
		if (!closure) {
			luaL_argerror(L, 1, obfuscate("invalid closure provided in clonefunction").decrypt().c_str());
		}

		const auto it = globals::NewCClosureVector.find(clvalue(luaA_toobject(L, 1)));
		auto originalClosure = it != globals::NewCClosureVector.end() ? it->second : nullptr;
		if (originalClosure) { // if it is a new cc losure then we will use that
			setclvalue(L, L->top, originalClosure);
			incr_top(L);
		}

		const auto index = originalClosure ? -1 : 1;

		luaC_checkGC(L);
		luaC_threadbarrier(L);
		StkId p = index2addr(L, index);
		api_check(L, isLfunction(p));
		Closure* cl = clvalue(p);
		api_check(L, (cl->nupvalues) <= (L->top - L->base));

		if (!cl->isC) // lua closures
		{
			Closure* newcl = luaF_newLclosure(L, cl->nupvalues, cl->env ? cl->env : L->gt, cl->l.p);
			if (newcl->env)
				luaC_objbarrier(L, newcl, newcl->env);
			if (newcl->l.p)
				luaC_objbarrier(L, newcl, newcl->l.p);

			for (int i = 0; i < cl->nupvalues; ++i)
				setobj2n(L, &newcl->l.uprefs[i], luaO_nilobject);

			for (int i = 0; i < cl->nupvalues; ++i) {
				setobj2n(L, &newcl->l.uprefs[i], &cl->l.uprefs[i]);
				luaC_barrier(L, newcl, &newcl->l.uprefs[i]);
			}

			newcl->nupvalues = cl->nupvalues;

			setclvalue(L, L->top, newcl);
			incr_top(L);
		}
		else { // c closures
			Closure* newcl = luaF_newCclosure(L, cl->nupvalues, cl->env);

			newcl->c.f = [](lua_State* L) { return 0; };
			newcl->c.cont = [](lua_State* L, int status) { return 0; };

			for (int i = 0; i < cl->nupvalues; i++)
				setobj2n(L, &newcl->c.upvals[i], &cl->c.upvals[i]);

			newcl->nupvalues = cl->nupvalues;
			newcl->c.f = (lua_CFunction)cl->c.f;
			newcl->c.cont = (lua_Continuation)cl->c.cont;
			newcl->c.debugname = (TString*)cl->c.debugname;
			if (newcl->c.debugname)
				luaC_objbarrier(L, newcl, newcl->c.debugname);

			for (auto* f : globals::functionArray) {
				if (f == cl) {
					globals::functionArray.push_back(newcl);
					break;
				}
			}

			setclvalue(L, L->top, newcl);
			incr_top(L);
		}

		lua_ref(L, -1);

		return 1;
	}

	int getwrappedoriginal(lua_State* L)
	{
		lua_check(L, 1);
		luaL_checktype(L, 1, LUA_TFUNCTION);

		Closure* func = clvalue(luaA_toobject(L, 1));

		auto it = globals::NewCClosureVector.find(func);
		if (it == globals::NewCClosureVector.end() || it->second == nullptr) {
			luaL_argerror(L, 1, obfuscate("cant get original lua closure from a non-newcclosure function").decrypt().c_str());
			return 0;
		}

		setclvalue(L, L->top, it->second);
		incr_top(L);

		return 1;
	}

	int newlclosure(lua_State* L)
	{
		lua_check(L, 1);
		luaL_checktype(L, 1, LUA_TFUNCTION);

		lua_newtable(L);
		lua_newtable(L);

		lua_getfenv(L, 1);
		lua_setfield(L, -2, obfuscate("__index").decrypt().c_str());
		lua_setreadonly(L, -1, true);
		lua_setmetatable(L, -2);

		lua_pushvalue(L, 1);
		lua_setfield(L, -2, obfuscate("NEW_L_CLOSURE").decrypt().c_str());
		static std::string compiledBytecode;
		if (compiledBytecode.empty()) {
			const std::string code = std::string(obfuscate("return NEW_L_CLOSURE(...)").decrypt().view());
			compiledBytecode = Scheduler::Compile(code);
		}
		const std::string chunkName = std::string(obfuscate("AngolaExec").decrypt().view());
		luau_load(L, chunkName.c_str(), compiledBytecode.c_str(), compiledBytecode.length(), -1);

		const auto loadedClosure = lua_toclosure(L, -1);
		TaskScheduler::SetProtoCapabilities(loadedClosure->l.p, const_cast<uintptr_t*>(&maxCaps));

		return 1;
	}

#define lua_pushoclosure(L, C) setclvalue(L, L->top, C); incr_top(L)

	int hookfunction(lua_State* L)
	{
		lua_check(L, 2);

		luaL_checktype(L, 1, LUA_TFUNCTION);
		luaL_checktype(L, 2, LUA_TFUNCTION);

		Closure* originalClosure = lua_toclosure(L, 1);
		if (!globals::HookedMaxUpvalues.contains(originalClosure))
			globals::HookedMaxUpvalues[originalClosure] = originalClosure->nupvalues;

		lua_getglobal(L, envobfuscate("clonefunction").decrypt().c_str());
		lua_pushvalue(L, 1); // push 1st arg of hookfunction onto clonefunction
		lua_call(L, 1, 1); // 1 arg and 1 result

		const auto originalClonedFunction = lua_toclosure(L, -1);

		const auto functionToHook = lua_toclosure(L, 1);
		const auto functionToHookWith = lua_toclosure(L, 2);

		if (globals::NewCClosureVector.contains(functionToHook) && globals::NewCClosureVector.contains(functionToHookWith))
		{
			globals::NewCClosureVector[originalClonedFunction] = globals::NewCClosureVector[functionToHook];
			globals::NewCClosureVector[functionToHook] = globals::NewCClosureVector[functionToHookWith];

			lua_pushoclosure(L, originalClonedFunction);

			const auto it = globals::HookedFunctions.find(originalClosure);
			Closure* Saved_original = it != globals::HookedFunctions.end() ? it->second : nullptr;

			if (lua_type(L, -1) == LUA_TFUNCTION && Saved_original == nullptr) {
				Closure* hookfunctionReturnedClosure = lua_toclosure(L, -1);

				globals::HookedFunctions[originalClosure] = hookfunctionReturnedClosure;
			}

			return 1;
		}

		if ((functionToHook->isC && globals::NewCClosureVector.contains(functionToHook)))
		{
			if (!functionToHookWith->isC) {
				lua_getglobal(L, envobfuscate("newcclosure").decrypt().c_str());
				lua_pushvalue(L, 2);
				lua_call(L, 1, 1);
			}
			else {
				lua_pushvalue(L, 2);
				lua_ref(L, -1);
			}

			globals::NewCClosureVector[originalClonedFunction] = globals::NewCClosureVector[functionToHook];
			globals::NewCClosureVector[functionToHook] = { lua_toclosure(L, -1) };

			lua_pushoclosure(L, originalClonedFunction);

			const auto it = globals::HookedFunctions.find(originalClosure);
			Closure* Saved_original = it != globals::HookedFunctions.end() ? it->second : nullptr;

			if (lua_type(L, -1) == LUA_TFUNCTION && Saved_original == nullptr) {
				Closure* hookfunctionReturnedClosure = lua_toclosure(L, -1);

				globals::HookedFunctions[originalClosure] = hookfunctionReturnedClosure;
			}

			return 1;
		}

		if (functionToHook->isC)
		{
			if (functionToHookWith->isC && globals::NewCClosureVector.contains(functionToHookWith) && functionToHookWith->nupvalues <= functionToHook->nupvalues) {
				lua_pushvalue(L, 2);
			}
			else if (functionToHookWith->isC && functionToHookWith->nupvalues <= functionToHook->nupvalues) {
				lua_pushvalue(L, 2);
			}
			else {
				lua_getglobal(L, envobfuscate("newcclosure").decrypt().c_str());
				lua_pushvalue(L, 2);
				lua_call(L, 1, 1);
			}

			const auto finalHookWith = lua_toclosure(L, -1);

			const lua_CFunction hookWithF = finalHookWith->c.f;
			const lua_Continuation hookWithCont = finalHookWith->c.cont;
			if (hookWithF == ClosureUtils::FunctionCallHandler || hookWithF == ClosureUtils::FunctionCallHandlerNoYield)
				globals::NewCClosureVector[functionToHook] = { finalHookWith };
			else
				globals::NewCClosureVector.erase(functionToHook);

			functionToHook->c.f = [](lua_State* L) { return 0; };
			functionToHook->c.cont = [](lua_State* L, int status) { return 0; };
			functionToHook->env = finalHookWith->env;
			functionToHook->stacksize = finalHookWith->stacksize;
			functionToHook->preload = finalHookWith->preload;

			for (int i = 0; i < functionToHook->nupvalues; i++)
				setobj2n(L, &functionToHook->c.upvals[i], luaO_nilobject);

			for (int i = 0; i < finalHookWith->nupvalues; i++) {
				setobj2n(L, &functionToHook->c.upvals[i], &finalHookWith->c.upvals[i]);
				luaC_barrier(L, functionToHook, &functionToHook->c.upvals[i]);
			}

			globals::HookedMaxUpvalues[originalClosure] = (std::max)(globals::HookedMaxUpvalues[originalClosure], finalHookWith->nupvalues);
			functionToHook->nupvalues = finalHookWith->nupvalues;
			functionToHook->c.f = hookWithF;
			functionToHook->c.cont = hookWithCont;
			if (functionToHook->env)
				luaC_objbarrier(L, functionToHook, functionToHook->env);
			if (functionToHook->c.debugname)
				luaC_objbarrier(L, functionToHook, functionToHook->c.debugname);

			lua_pushoclosure(L, originalClonedFunction);

			const auto it = globals::HookedFunctions.find(originalClosure);
			Closure* Saved_original = it != globals::HookedFunctions.end() ? it->second : nullptr;

			if (lua_type(L, -1) == LUA_TFUNCTION && Saved_original == nullptr) {
				Closure* hookfunctionReturnedClosure = lua_toclosure(L, -1);

				globals::HookedFunctions[originalClosure] = hookfunctionReturnedClosure;
			}

			return 1;
		}

		if (!functionToHook->isC)
		{
			const bool wrappedInNewL = (functionToHookWith->isC || functionToHookWith->nupvalues > functionToHook->nupvalues);
			if (wrappedInNewL) {
				lua_getglobal(L, envobfuscate("newlclosure").decrypt().c_str());
				lua_pushvalue(L, 2);
				lua_call(L, 1, 1);
			}
			else {
				lua_pushvalue(L, 2);
			}
			lua_ref(L, -1);

			const auto finalHookWith = lua_toclosure(L, -1);

			if (wrappedInNewL && finalHookWith && finalHookWith->l.p && functionToHook->l.p) {
				finalHookWith->l.p->linedefined = functionToHook->l.p->linedefined;
				finalHookWith->l.p->source.Set(functionToHook->l.p->source.Get());
			}

			functionToHook->env = (LuaTable*)finalHookWith->env;
			functionToHook->l.p = (Proto*)finalHookWith->l.p;
			functionToHook->stacksize = finalHookWith->stacksize;
			functionToHook->preload = finalHookWith->preload;

			for (int i = 0; i < functionToHook->nupvalues; i++)
				setobj2n(L, &functionToHook->l.uprefs[i], luaO_nilobject);

			for (int i = 0; i < finalHookWith->nupvalues; i++) {
				setobj2n(L, &functionToHook->l.uprefs[i], &finalHookWith->l.uprefs[i]);
				luaC_barrier(L, functionToHook, &functionToHook->l.uprefs[i]);
			}

			globals::HookedMaxUpvalues[originalClosure] = (std::max)(globals::HookedMaxUpvalues[originalClosure], finalHookWith->nupvalues);
			functionToHook->nupvalues = finalHookWith->nupvalues;
			if (functionToHook->env)
				luaC_objbarrier(L, functionToHook, functionToHook->env);
			if (functionToHook->l.p)
				luaC_objbarrier(L, functionToHook, functionToHook->l.p);

			lua_pushoclosure(L, originalClonedFunction);
			lua_ref(L, -2);

			const auto it = globals::HookedFunctions.find(originalClosure);
			Closure* Saved_original = it != globals::HookedFunctions.end() ? it->second : nullptr;

			if (lua_type(L, -1) == LUA_TFUNCTION && Saved_original == nullptr) {
				Closure* hookfunctionReturnedClosure = lua_toclosure(L, -1);

				globals::HookedFunctions[originalClosure] = hookfunctionReturnedClosure;
			}

			return 1;
		}

		luaL_error(L, obfuscate("unsupported type of hook!").decrypt().c_str());

		//lua_check(L, 2);
		//luaL_checktype(L, 1, LUA_TFUNCTION);
		//luaL_checktype(L, 2, LUA_TFUNCTION);

		//Closure* Original = clvalue(luaA_toobject(L, 1));
		//Closure* Hook = clvalue(luaA_toobject(L, 2));
		//lua_ref(L, 1);
		//lua_ref(L, 2);

		//ClosureUtils::closure_type OriginalType = ClosureUtils::GetClosureType(Original);
		//ClosureUtils::closure_type HookType = ClosureUtils::GetClosureType(Hook);

		//// clonefunction(Original)
		//lua_pushcclosurek(L, clonefunction, nullptr, 0, 0);
		//lua_pushvalue(L, 1);
		//lua_call(L, 1, 1);

		//lua_ref(L, -1);
		//Closure* ClonedOriginal = clvalue(luaA_toobject(L, -1));

		//if (OriginalType == ClosureUtils::cclosure) {

		//}
	}

	int isfunctionhooked(lua_State* L)
	{
		lua_check(L, 1);
		luaL_checktype(L, 1, LUA_TFUNCTION);

		Closure* closure = clvalue(luaA_toobject(L, 1));

		lua_pushboolean(L, globals::HookedFunctions.contains(closure));
		return 1;
	}

	int restorefunction(lua_State* L)
	{
		lua_check(L, 1);
		luaL_checktype(L, 1, LUA_TFUNCTION);

		Closure* hooked_original = lua_toclosure(L, 1);
		const auto it = globals::HookedFunctions.find(hooked_original);
		Closure* Saved_original = it != globals::HookedFunctions.end() ? it->second : nullptr;

		if (Saved_original != nullptr) {
			if (!hooked_original->isC && !Saved_original->isC) {
				uint8_t maxUpv = hooked_original->nupvalues;
				if (const auto maxIt = globals::HookedMaxUpvalues.find(hooked_original); maxIt != globals::HookedMaxUpvalues.end())
					maxUpv = (std::max)(maxUpv, maxIt->second);

				hooked_original->env = Saved_original->env;
				hooked_original->l.p = Saved_original->l.p;
				hooked_original->stacksize = Saved_original->stacksize;
				hooked_original->preload = Saved_original->preload;

				for (int i = 0; i < maxUpv; i++)
					setobj2n(L, &hooked_original->l.uprefs[i], luaO_nilobject);
				for (int i = 0; i < Saved_original->nupvalues; i++) {
					setobj2n(L, &hooked_original->l.uprefs[i], &Saved_original->l.uprefs[i]);
					luaC_barrier(L, hooked_original, &hooked_original->l.uprefs[i]);
				}

				hooked_original->nupvalues = Saved_original->nupvalues;
				if (hooked_original->l.p)
					luaC_objbarrier(L, hooked_original, hooked_original->l.p);
				if (hooked_original->env)
					luaC_objbarrier(L, hooked_original, hooked_original->env);
			}
			else if (hooked_original->isC && Saved_original->isC) {
				uint8_t maxUpv = hooked_original->nupvalues;
				if (const auto maxIt = globals::HookedMaxUpvalues.find(hooked_original); maxIt != globals::HookedMaxUpvalues.end())
					maxUpv = (std::max)(maxUpv, maxIt->second);

				if (const auto ncIt = globals::NewCClosureVector.find(Saved_original); ncIt != globals::NewCClosureVector.end())
					globals::NewCClosureVector[hooked_original] = ncIt->second;
				else
					globals::NewCClosureVector.erase(hooked_original);

				hooked_original->c.f = [](lua_State*) { return 0; };
				hooked_original->c.cont = [](lua_State*, int) { return 0; };
				hooked_original->env = Saved_original->env;
				hooked_original->stacksize = Saved_original->stacksize;
				hooked_original->preload = Saved_original->preload;

				for (int i = 0; i < maxUpv; i++)
					setobj2n(L, &hooked_original->c.upvals[i], luaO_nilobject);
				for (int i = 0; i < Saved_original->nupvalues; i++) {
					setobj2n(L, &hooked_original->c.upvals[i], &Saved_original->c.upvals[i]);
					luaC_barrier(L, hooked_original, &hooked_original->c.upvals[i]);
				}

				hooked_original->nupvalues = Saved_original->nupvalues;
				hooked_original->c.debugname = Saved_original->c.debugname;
				hooked_original->c.f = (lua_CFunction)Saved_original->c.f;
				hooked_original->c.cont = (lua_Continuation)Saved_original->c.cont;
				if (hooked_original->c.debugname)
					luaC_objbarrier(L, hooked_original, hooked_original->c.debugname);
				if (hooked_original->env)
					luaC_objbarrier(L, hooked_original, hooked_original->env);
			}
			else {
				lua_settop(L, 0);
				lua_pushoclosure(L, hooked_original);
				lua_pushoclosure(L, Saved_original);
				hookfunction(L);
			}

			globals::HookedFunctions.erase(hooked_original);
			globals::HookedMaxUpvalues.erase(hooked_original);
		}
		else
			luaL_argerror(L, 1, obfuscate("function is not hooked!").decrypt().c_str());

		return 0;
	}


	//std::unordered_set<void*> hiddenStackFrames{};
	//
	//bool IsClosureHidden(lua_State* L, const Closure* cl) 
	//{
	//	const auto targetWhat = cl->isC ? static_cast<void*>(cl->c.f) : static_cast<void*>(cl->l.p);
	//	return hiddenStackFrames.contains(targetWhat);
	//}
	//
	//#define isnewcclosurebyp(cl) (cl->isC && cl->c.f == newcclosure_proxy && cl->c.cont == newcclosure_proxycont)
	//
	//std::vector<Closure*> GetWrappedClosures(lua_State* L, Closure* func) 
	//{
	//	auto vec = std::vector<Closure*>{};
	//
	//	if (isnewcclosurebyp(func)) {
	//		const auto& lpContext = GetExecutorContext(L);
	//
	//		auto underlying = func;
	//
	//		if (lpContext->newcclosureMap.contains(underlying)) {
	//			auto ref = lpContext->newcclosureMap.at(underlying).GetReferencedObject(L);
	//			if (ref.has_value()) {
	//				underlying = ref.value();
	//				vec.emplace_back(underlying);
	//			}
	//			else {
	//				underlying = nullptr;
	//			}
	//		}
	//
	//		if (underlying == nullptr) [[unlikely]]
	//			return vec;
	//
	//		for (auto x : GetWrappedClosures(L, underlying))
	//			vec.emplace_back(x);
	//
	//		return vec;
	//	}
	//
	//	if (!func->isC) {
	//		auto state = islclosure(L, func);
	//		if (!state.first) {
	//			vec.emplace_back(func);
	//			return vec;
	//		}
	//
	//		for (auto x : GetWrappedClosures(L, state.second))
	//			vec.emplace_back(x);
	//
	//		return vec;
	//	}
	//
	//	return vec; // C closures cannot be wrapped outside of newcclosure.
	//}
	//
	//int sethiddenstack(lua_State* L)
	//{
	//	VoidClient();
	//
	//	luaL_argexpected(L, lua_isfunction(L, 1) || lua_isnumber(L, 1), 1, "function or number");
	//	const bool shouldHide = luaL_optboolean(L, 2, 1);
	//
	//	Closure* lpClosure;
	//
	//	if (lua_isfunction(L, 1)) {
	//		lpClosure = lua_toclosure(L, 1);
	//	}
	//	else {
	//		const auto dwLevel = lua_tointeger(L, 1);
	//
	//		lua_Debug DebugInfo{};
	//
	//		if (!lua_getinfo(L, dwLevel, "f", &DebugInfo))
	//			luaL_argerrorL(L, 1, "level out of range");
	//
	//		lpClosure = lua_toclosure(L, -1);
	//		lua_remove(L, 1);
	//		lua_insert(L, 1);
	//	}
	//
	//	const bool finalShouldHide = luaL_optboolean(L, 2, 1);
	//
	//	const bool isCurrentlyHidden = IsClosureHidden(L, lpClosure);
	//
	//	if (isCurrentlyHidden) {
	//		if (!finalShouldHide) {
	//			auto wrapped = GetWrappedClosures(L, lpClosure);
	//			if (!wrapped.empty()) {
	//				// Walk wrapped frames to unhide all nested frames.
	//				for (const auto& cl : wrapped)
	//					lpExecutorContext->UnhideClosure(cl);
	//			}
	//			lpExecutorContext->UnhideClosure(lpClosure);
	//		}
	//	}
	//	else if (finalShouldHide) {
	//		auto wrapped = GetWrappedClosures(L, lpClosure);
	//		if (!wrapped.empty()) {
	//			for (const auto& cl : wrapped)
	//				lpExecutorContext->HideClosure(cl);
	//		}
	//		lpExecutorContext->HideClosure(lpClosure);
	//	}
	//
	//	return 0;
	//}

	void Load(lua_State* L)
	{
		globals::RegisterGlobal(L, envobfuscate("loadstring").decrypt().c_str(), loadstring);

		globals::RegisterGlobal(L, envobfuscate("checkcaller").decrypt().c_str(), checkcaller);

		globals::RegisterGlobal(L, envobfuscate("iscclosure").decrypt().c_str(), iscclosure);

		globals::RegisterGlobal(L, envobfuscate("islclosure").decrypt().c_str(), isluaclosure);
		globals::RegisterGlobal(L, envobfuscate("isluaclosure").decrypt().c_str(), isluaclosure);

		globals::RegisterGlobal(L, envobfuscate("isexecutorclosure").decrypt().c_str(), isexecutorclosure);
		globals::RegisterGlobal(L, envobfuscate("isourclosure").decrypt().c_str(), isexecutorclosure);
		globals::RegisterGlobal(L, envobfuscate("checkclosure").decrypt().c_str(), isexecutorclosure);

		globals::RegisterGlobal(L, envobfuscate("isnewcclosure").decrypt().c_str(), isnewcclosure);

		globals::RegisterGlobal(L, envobfuscate("getscriptclosure").decrypt().c_str(), getscriptclosure);
		globals::RegisterGlobal(L, envobfuscate("getscriptfunction").decrypt().c_str(), getscriptclosure);

		globals::RegisterGlobal(L, envobfuscate("comparefunctions").decrypt().c_str(), comparefunctions);

		globals::RegisterGlobal(L, envobfuscate("clonefunction").decrypt().c_str(), clonefunction);

		globals::RegisterGlobal(L, envobfuscate("newcclosure").decrypt().c_str(), newcclosure);
		globals::RegisterGlobal(L, envobfuscate("newlclosure").decrypt().c_str(), newlclosure);

		globals::RegisterGlobal(L, envobfuscate("hookfunction").decrypt().c_str(), hookfunction);
		globals::RegisterGlobal(L, envobfuscate("hookfunc").decrypt().c_str(), hookfunction);
		globals::RegisterGlobal(L, envobfuscate("replaceclosure").decrypt().c_str(), hookfunction);

		globals::RegisterGlobal(L, envobfuscate("isfunctionhooked").decrypt().c_str(), isfunctionhooked);
		globals::RegisterGlobal(L, envobfuscate("isclosurehooked").decrypt().c_str(), isfunctionhooked);

		globals::RegisterGlobal(L, envobfuscate("restorefunction").decrypt().c_str(), restorefunction);
		globals::RegisterGlobal(L, envobfuscate("restorefunc").decrypt().c_str(), restorefunction);
	}
}