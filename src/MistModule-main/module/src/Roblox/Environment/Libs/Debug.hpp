#pragma once

#include <include.hpp>
#include <lmem.h>
#include <lstring.h>

namespace Debug {
	int debug_getinfo(lua_State* L)
	{
		luaL_checkany(L, 1);

		if (!(lua_isfunction(L, 1) || lua_isnumber(L, 1)))
		{
			luaL_argerror(L, 1, obfuscate("function or number").decrypt().c_str());
		}

		int level;
		if (lua_isnumber(L, 1)) {
			level = lua_tointeger(L, 1);
		}
		else {
			level = -lua_gettop(L);
		}

		auto desc = std::string(obfuscate("sluanf").decrypt().view());

		lua_Debug ar;
		if (!lua_getinfo(L, level, desc.c_str(), &ar))
		{
			luaL_argerror(L, 1, obfuscate("invalid level").decrypt().c_str());
		}

		if (!lua_isfunction(L, -1)) {
			luaL_argerror(L, 1, obfuscate("level doesnt point to a function").decrypt().c_str());
		}

		lua_newtable(L);

		if (std::strchr(desc.c_str(), 's'))
		{
			lua_pushstring(L, ar.source);
			lua_setfield(L, -2, obfuscate("source").decrypt().c_str());

			lua_pushstring(L, ar.short_src);
			lua_setfield(L, -2, obfuscate("short_src").decrypt().c_str());

			lua_pushstring(L, ar.what);
			lua_setfield(L, -2, obfuscate("what").decrypt().c_str());

			lua_pushinteger(L, ar.linedefined);
			lua_setfield(L, -2, obfuscate("linedefined").decrypt().c_str());
		}

		if (std::strchr(desc.c_str(), 'l'))
		{
			lua_pushinteger(L, ar.currentline);
			lua_setfield(L, -2, obfuscate("currentline").decrypt().c_str());
		}

		if (std::strchr(desc.c_str(), 'u'))
		{
			lua_pushinteger(L, ar.nupvals);
			lua_setfield(L, -2, obfuscate("nups").decrypt().c_str());
		}

		if (std::strchr(desc.c_str(), 'a'))
		{
			lua_pushinteger(L, ar.isvararg);
			lua_setfield(L, -2, obfuscate("is_vararg").decrypt().c_str());

			lua_pushinteger(L, ar.nparams);
			lua_setfield(L, -2, obfuscate("numparams").decrypt().c_str());
		}

		if (std::strchr(desc.c_str(), 'n'))
		{
			lua_pushstring(L, ar.name);
			lua_setfield(L, -2, obfuscate("name").decrypt().c_str());
		}

		if (std::strchr(desc.c_str(), 'f'))
		{
			lua_pushvalue(L, -2);
			lua_remove(L, -3);
			lua_setfield(L, -2, obfuscate("func").decrypt().c_str());
		}

		return 1;
	}

	Closure* header_get_function(lua_State* L, bool allowCclosure = false, bool popcl = true)
	{
		luaL_checkany(L, 1);

		if (!(lua_isfunction(L, 1) || lua_isnumber(L, 1)))
		{
			luaL_argerror(L, 1, obfuscate("function or number").decrypt().c_str());
		}

		int level = 0;
		if (lua_isnumber(L, 1))
		{
			level = lua_tointeger(L, 1);

			if (level <= 0)
			{
				luaL_argerror(L, 1, obfuscate("level out of range").decrypt().c_str());
			}
		}
		else if (lua_isfunction(L, 1))
		{
			level = -lua_gettop(L);
		}

		lua_Debug ar;
		if (!lua_getinfo(L, level, obfuscate("f").decrypt().c_str(), &ar))
		{
			luaL_argerror(L, 1, obfuscate("invalid level").decrypt().c_str());
		}

		if (!lua_isfunction(L, -1))
			luaL_argerror(L, 1, obfuscate("level does not point to a function").decrypt().c_str());
		if (lua_iscfunction(L, -1) && !allowCclosure)
			luaL_argerror(L, 1, obfuscate("level points to c function").decrypt().c_str());

		if (!allowCclosure && lua_iscfunction(L, -1))
		{
			luaL_argerror(L, 1, obfuscate("luau function expected").decrypt().c_str());
		}

		auto function = clvalue(luaA_toobject(L, -1));
		if (popcl) lua_pop(L, 1);

		return function;
	}

	int debug_getupvalues(lua_State* L)
	{
		luaL_checkany(L, 1);

		Closure* function = header_get_function(L, true, false);
		lua_newtable(L);


		for (int i = 0; i < function->nupvalues; i++) {
			TValue* upval;

			const char* upvalue_name = aux_upvalue_2(function, i + 1, &upval);

			if (upvalue_name) {
				if (iscollectable(upval))
					luaC_threadbarrier(L);

				lua_rawcheckstack(L, 1);

				L->top->value = upval->value;
				L->top->tt = upval->tt;
				L->top++;

				lua_rawseti(L, -2, i + 1);
			}

		}

		return 1;
	}

	int debug_getupvalue(lua_State* L)
	{
		const auto function = header_get_function(L, true, false);
		const auto idx = lua_tointeger(L, 2);

		int level = -lua_gettop(L);;

		if (function->nupvalues <= 0)
		{
			luaL_argerror(L, 1, obfuscate("function has no upvalues").decrypt().c_str());
		}


		lua_Debug ar;
		if (!lua_getinfo(L, level, obfuscate("f").decrypt().c_str(), &ar))
			luaL_error(L, obfuscate("invalid level").decrypt().c_str());

		const char* name = lua_getupvalue(L, -1, idx);
		if (!name) {
			lua_pushnil(L);
			return 1;
		}

		return 1;
	}

	int debug_setupvalue(lua_State* L)
	{
		const auto function = header_get_function(L, false, false);
		const auto idx = lua_tointeger(L, 2);

		if (function->nupvalues <= 0)
		{
			luaL_argerror(L, 1, obfuscate("function has no upvalues").decrypt().c_str());
		}

		if (!(idx >= 1 && idx <= function->nupvalues))
		{
			luaL_argerror(L, 2, obfuscate("index out of range").decrypt().c_str());
		}

		lua_pushvalue(L, 3);
		lua_setupvalue(L, -2, idx);
		return 1;
	}



	int debug_getconstants(lua_State* L)
	{
		const auto function = header_get_function(L);
		const auto p = (Proto*)function->l.p;

		lua_createtable(L, p->sizek, 0);

		for (int i = 0; i < p->sizek; i++)
		{
			TValue k = p->k[i];

			if (k.tt == LUA_TNIL || k.tt == LUA_TFUNCTION || k.tt == LUA_TTABLE)
			{
				lua_pushnil(L);
			}
			else
			{
				luaC_threadbarrier(L)
					luaA_pushvalue(L, &k);
			}
			lua_rawseti(L, -2, i + 1);
		}

		return 1;
	}

	int debug_getconstant(lua_State* L)
	{
		const auto function = header_get_function(L);
		const auto idx = luaL_checkinteger(L, 2);
		const auto p = (Proto*)function->l.p;

		const auto level = -lua_gettop(L);

		if (p->sizek <= 0)
		{
			luaL_argerror(L, 1, obfuscate("function has no constants").decrypt().c_str());
		}

		lua_Debug ar;
		if (!lua_getinfo(L, level, obfuscate("f").decrypt().c_str(), &ar))
			luaL_error(L, obfuscate("invalid level").decrypt().c_str());

		// index out of range
		if (!(idx >= 1 && idx <= p->sizek)) {
			luaL_error(L, obfuscate("out of bounds index").decrypt().c_str());
		}


		const auto k = &p->k[idx - 1];

		if (k->tt == LUA_TNIL || k->tt == LUA_TTABLE || k->tt == LUA_TFUNCTION) {
			lua_pushnil(L);
			return 1;
		}

		luaA_pushvalue(L, k);
		return 1;
	}

	int debug_setconstant(lua_State* L)
	{
		luaL_checkany(L, 3);

		const auto function = header_get_function(L);
		const auto idx = luaL_checkinteger(L, 2);
		const auto p = (Proto*)function->l.p;

		if (p->sizek <= 0)
		{
			luaL_argerror(L, 1, obfuscate("function has no constants").decrypt().c_str());
		}

		if (!(idx >= 1 && idx <= p->sizek))
		{
			luaL_argerror(L, 2, obfuscate("index out of range").decrypt().c_str());
		}

		TValue* k = &p->k[idx - 1];

		if (k->tt == LUA_TFUNCTION || k->tt == LUA_TTABLE)
		{
			return 0;
		}
		else
		{
			if (k->tt == luaA_toobject(L, 3)->tt)
			{
				setobj2s(L, k, luaA_toobject(L, 3));
			}
		}

		return 0;
	}

	Proto* clone_proto(lua_State* L, Proto* proto) {
		static std::vector<Instruction> cachedReturnCode;
		if (cachedReturnCode.empty()) {
			auto bytecode = Scheduler::Compile(std::string(obfuscate("return").decrypt().view()));
			const std::string chunkName = std::string(obfuscate("AngolaExec").decrypt().view());
			if (luau_load(L, chunkName.c_str(), bytecode.c_str(), bytecode.length(), 0) == LUA_OK) {
				Closure* cl = clvalue(index2addr(L, -1));
				if (cl && !cl->isC && cl->l.p && cl->l.p->code && cl->l.p->sizecode > 0) {
					cachedReturnCode.assign(cl->l.p->code, cl->l.p->code + cl->l.p->sizecode);
				}
				lua_pop(L, 1);
			}
		}

		Proto* clone = luaF_newproto(L);
		const uint8_t mc = clone->memcat;

		clone->sizek = proto->sizek;
		if (proto->sizek > 0 && proto->k) {
			clone->k = luaM_newarray(L, proto->sizek, TValue, mc);
			for (int i = 0; i < proto->sizek; ++i)
				setobj2n(L, &clone->k[i], &proto->k[i]);
		}

		const LocVar* srcLocvars = proto->locvars.Get();
		if (proto->sizelocvars > 0 && srcLocvars) {
			clone->sizelocvars = proto->sizelocvars;
			clone->locvars = luaM_newarray(L, proto->sizelocvars, LocVar, mc);
			for (int i = 0; i < proto->sizelocvars; ++i) {
				if (srcLocvars[i].varname) {
					const auto varname = getstr(srcLocvars[i].varname);
					clone->locvars[i].varname = luaS_newlstr(L, varname, strlen(varname));
				} else {
					clone->locvars[i].varname = nullptr;
				}
				clone->locvars[i].endpc = srcLocvars[i].endpc;
				clone->locvars[i].reg = srcLocvars[i].reg;
				clone->locvars[i].startpc = srcLocvars[i].startpc;
			}
		}

		clone->nups = proto->nups;
		clone->linedefined = proto->linedefined;

		if (proto->debugname) {
			const auto debugname = getstr(proto->debugname);
			clone->debugname = luaS_newlstr(L, debugname, strlen(debugname));
		}

		if (proto->source) {
			const auto source = getstr(proto->source);
			clone->source = luaS_newlstr(L, source, strlen(source));
		}

		clone->numparams = proto->numparams;
		clone->is_vararg = proto->is_vararg;
		clone->maxstacksize = proto->maxstacksize;
		clone->bytecodeid = proto->bytecodeid;

		if (!cachedReturnCode.empty()) {
			clone->sizecode = static_cast<int>(cachedReturnCode.size());
			clone->code = luaM_newarray(L, clone->sizecode, Instruction, mc);
			for (int i = 0; i < clone->sizecode; ++i)
				clone->code[i] = cachedReturnCode[i];
			clone->codeentry = clone->code;
		}

		if (proto->sizep > 0 && proto->p) {
			clone->sizep = proto->sizep;
			clone->p = luaM_newarray(L, proto->sizep, Proto*, mc);
			for (int i = 0; i < proto->sizep; ++i) {
				clone->p[i] = proto->p[i] ? clone_proto(L, proto->p[i]) : nullptr;
			}
		}

		return clone;
	}

	auto debug_getproto(lua_State* L) -> int32_t
	{
		luaL_argexpected(L, lua_isLfunction(L, 1) || lua_isnumber(L, 1), 1, obfuscate("lua function or number").decrypt().c_str());
		luaL_checktype(L, 2, LUA_TNUMBER);

		Closure* closure = nullptr;
		int index = lua_tointeger(L, 2);
		bool active = luaL_optboolean(L, 3, false);

		if (lua_isfunction(L, 1)) {
			closure = clvalue(luaA_toobject(L, 1));
		}
		else if (lua_isnumber(L, 1)) {
			lua_Debug dbg_info;

			int level = lua_tointeger(L, 1);
			int callstack_size = static_cast<int>(L->ci - L->base_ci);

			if (level <= 0 || callstack_size <= level)
				luaL_argerrorL(L, 1, obfuscate("level out of bounds").decrypt().c_str());
			if (!lua_getinfo(L, level, obfuscate("f").decrypt().c_str(), &dbg_info))
				luaL_argerrorL(L, 1, obfuscate("level out of bounds").decrypt().c_str());

			if (!lua_isfunction(L, -1))
				luaL_argerrorL(L, 1, obfuscate("level does not point to a function").decrypt().c_str());
			if (lua_iscfunction(L, -1))
				luaL_argerrorL(L, 1, obfuscate("lua function expected").decrypt().c_str());
			closure = clvalue(luaA_toobject(L, -1));
			lua_pop(L, 1);
		}

		Proto* p = closure->l.p;

		if (index <= 0 || index > p->sizep)
			luaL_argerrorL(L, 2, obfuscate("index out of bounds").decrypt().c_str());

		Proto* wanted_proto = p->p[index - 1];

		if (!active) {
			luaC_checkGC(L);
			luaC_threadbarrier(L);
			lua_rawcheckstack(L, 1);

			Proto* cloned_proto = clone_proto(L, wanted_proto);

			Closure* new_closure = luaF_newLclosure(L, cloned_proto->nups, closure->env ? closure->env : L->gt, cloned_proto);
			if (new_closure->env)
				luaC_objbarrier(L, new_closure, new_closure->env);
			luaC_objbarrier(L, new_closure, cloned_proto);

			setclvalue(L, L->top, new_closure);
			L->top++;
		}
		else {
			const global_State* g = L->global;
			int object_count = 0;

			lua_newtable(L);

			lua_gc(L, LUA_GCSTOP, 0);
			for (lua_Page* current_gco_page = g->allgcopages; current_gco_page; ) {
				lua_Page* next = current_gco_page->listnext;

				char* start;
				char* end;
				int busy_blocks;
				int block_size;

				luaM_getpagewalkinfo(current_gco_page, &start, &end, &busy_blocks, &block_size);

				for (char* pos = start; pos != end; pos += block_size) {
					GCObject* gc_object = reinterpret_cast<GCObject*>(pos);

					if (gc_object->gch.tt != LUA_TFUNCTION)
						continue;

					if (isdead(g, gc_object))
						continue;

					const Closure* gc_closure = reinterpret_cast<Closure*>(pos);

					if (gc_closure->l.p != wanted_proto)
						continue;

					luaC_checkGC(L);
					luaC_threadbarrier(L);

					L->top->value.gc = (GCObject*)gc_closure;
					L->top->tt = LUA_TFUNCTION;

					luaD_checkstack(L, 1);
					L->top++;

					lua_rawseti(L, -2, ++object_count);
				}

				current_gco_page = next;
			}
			lua_gc(L, LUA_GCRESTART, 0);
		}

		return 1;
	}

	auto debug_getprotos(lua_State* L) -> int32_t
	{
		luaL_argexpected(L, lua_isLfunction(L, 1) || lua_isnumber(L, 1), 1, obfuscate("lua function or number").decrypt().c_str());

		Closure* closure = nullptr;

		if (lua_isfunction(L, 1)) {
			closure = clvalue(luaA_toobject(L, 1));
		}
		else if (lua_isnumber(L, 1)) {
			lua_Debug dbg_info;

			int level = lua_tointeger(L, 1);
			int callstack_size = static_cast<int>(L->ci - L->base_ci);

			if (level <= 0 || callstack_size <= level)
				luaL_argerrorL(L, 1, obfuscate("level out of bounds").decrypt().c_str());
			if (!lua_getinfo(L, level, obfuscate("f").decrypt().c_str(), &dbg_info))
				luaL_argerrorL(L, 1, obfuscate("level out of bounds").decrypt().c_str());

			if (!lua_isfunction(L, -1))
				luaL_argerrorL(L, 1, obfuscate("level does not point to a function").decrypt().c_str());
			if (lua_iscfunction(L, -1))
				luaL_argerrorL(L, 1, obfuscate("lua function expected").decrypt().c_str());

			closure = clvalue(luaA_toobject(L, -1));
			lua_pop(L, 1);
		}

		Proto* p = closure->l.p;
		luaC_checkGC(L);
		Proto* oi = clone_proto(L, p);

		lua_newtable(L);

		for (int index = 0; index < p->sizep; index++) {
			luaC_checkGC(L);
			luaC_threadbarrier(L);
			lua_rawcheckstack(L, 1);

			Proto* wanted_proto = oi->p[index];
			Proto* cloned_proto = clone_proto(L, wanted_proto);

			Closure* new_closure = luaF_newLclosure(L, cloned_proto->nups, closure->env ? closure->env : L->gt, cloned_proto);
			if (new_closure->env)
				luaC_objbarrier(L, new_closure, new_closure->env);
			luaC_objbarrier(L, new_closure, cloned_proto);

			setclvalue(L, L->top, new_closure);
			L->top++;

			lua_rawseti(L, -2, index + 1);
		}
		return 1;
	}

	int debug_getstack(lua_State* L)
	{
		luaL_checkany(L, 1);

		if (!(lua_isfunction(L, 1) or lua_isnumber(L, 1)))
		{
			luaL_argerror(L, 1, obfuscate("function or number").decrypt().c_str());
		}

		int level = 0;
		if (lua_isnumber(L, 1))
		{
			level = lua_tonumber(L, 1);

			if (level <= 0)
			{
				luaL_argerror(L, 1, obfuscate("level out of range").decrypt().c_str());
			}
		}
		else if (lua_isfunction(L, 1))
		{
			level = -lua_gettop(L);
		}

		lua_Debug ar;
		if (!lua_getinfo(L, level, obfuscate("f").decrypt().c_str(), &ar))
		{
			luaL_argerror(L, 1, obfuscate("invalid level").decrypt().c_str());
		}

		if (!lua_isfunction(L, -1))
		{
			luaL_argerror(L, 1, obfuscate("level does not point to a function").decrypt().c_str());
		}

		if (lua_iscfunction(L, -1))
		{
			luaL_argerror(L, 1, obfuscate("luau function expected").decrypt().c_str());
		}

		lua_pop(L, 1);

		auto ci = L->ci[-level];

		if (lua_isnumber(L, 2))
		{
			const int idx = lua_tonumber(L, 2) - 1;

			if (idx >= cast_int(ci.top - ci.base) || idx < 0)
			{
				luaL_argerror(L, 2, obfuscate("index out of range").decrypt().c_str());
			}

			auto val = ci.base + idx;
			luaC_threadbarrier(L) luaA_pushvalue(L, val);
		}
		else
		{
			int idx = 0;
			lua_newtable(L);

			for (auto val = ci.base; val < ci.top; val++)
			{
				lua_pushnumber(L, idx++ + 1);

				luaC_threadbarrier(L) luaA_pushvalue(L, val);

				lua_settable(L, -3);
			}
		}

		return 1;
	}

	int debug_setstack(lua_State* L)
	{
		luaL_checkany(L, 1);

		if (!(lua_isfunction(L, 1) || lua_isnumber(L, 1)))
		{
			luaL_argerror(L, 1, obfuscate("function or number").decrypt().c_str());
		}

		int level = 0;
		if (lua_isnumber(L, 1))
		{
			level = lua_tointeger(L, 1);

			if (level <= 0)
			{
				luaL_argerror(L, 1, obfuscate("level out of range").decrypt().c_str());
			}
		}
		else if (lua_isfunction(L, 1))
		{
			level = -lua_gettop(L);
		}

		lua_Debug ar;
		if (!lua_getinfo(L, level, obfuscate("f").decrypt().c_str(), &ar))
		{
			luaL_argerror(L, 1, obfuscate("invalid level").decrypt().c_str());
		}

		if (!lua_isfunction(L, -1))
		{
			luaL_argerror(L, 1, obfuscate("level does not point to a function").decrypt().c_str());
		}

		if (lua_iscfunction(L, -1))
		{
			luaL_argerror(L, 1, obfuscate("luau function expected").decrypt().c_str());
		}

		lua_pop(L, 1);

		luaL_checkany(L, 3);

		auto ci = L->ci[-level];

		const auto idx = luaL_checkinteger(L, 2) - 1;
		if (idx >= cast_int(ci.top - ci.base) || idx < 0)
		{
			luaL_argerror(L, 2, obfuscate("index out of range").decrypt().c_str());
		}

		if ((ci.base + idx)->tt != luaA_toobject(L, 3)->tt)
		{
			luaL_argerror(L, 3, obfuscate("new value type does not match previous value type").decrypt().c_str());
		}

		setobj2s(L, (ci.base + idx), luaA_toobject(L, 3))
			return 0;
	}


	int debug_getregistry(lua_State* L)
	{
		lua_rawcheckstack(L, 1);
		luaC_threadbarrier(L);

		lua_pushvalue(L, LUA_REGISTRYINDEX);
		return 1;
	}

	void Load(lua_State* L)
	{
		lua_newtable(L);

		globals::RegisterField(L, envobfuscate("getinfo").decrypt().c_str(), debug_getinfo);

		globals::RegisterField(L, envobfuscate("getregistry").decrypt().c_str(), debug_getregistry);
		globals::RegisterField(L, envobfuscate("getreg").decrypt().c_str(), debug_getregistry);

		globals::RegisterField(L, envobfuscate("getupvalues").decrypt().c_str(), debug_getupvalues);
		globals::RegisterField(L, envobfuscate("getupvalue").decrypt().c_str(), debug_getupvalue);
		globals::RegisterField(L, envobfuscate("setupvalue").decrypt().c_str(), debug_setupvalue);

		globals::RegisterField(L, envobfuscate("getconstants").decrypt().c_str(), debug_getconstants);
		globals::RegisterField(L, envobfuscate("getconstant").decrypt().c_str(), debug_getconstant);
		globals::RegisterField(L, envobfuscate("setconstant").decrypt().c_str(), debug_setconstant);

		globals::RegisterField(L, envobfuscate("getproto").decrypt().c_str(), debug_getproto);
		globals::RegisterField(L, envobfuscate("getprotos").decrypt().c_str(), debug_getprotos);

		globals::RegisterField(L, envobfuscate("getstack").decrypt().c_str(), debug_getstack);
		globals::RegisterField(L, envobfuscate("setstack").decrypt().c_str(), debug_setstack);

		lua_getglobal(L->global->mainthread, envobfuscate("debug").decrypt().c_str());
		lua_pushnil(L->global->mainthread);

		while (lua_next(L->global->mainthread, -2) != 0) { //looping through debug table
			const char* key = lua_tolstring(L->global->mainthread, -2, nullptr);
			Closure* closure = clvalue(luaA_toobject(L->global->mainthread, -1));

			lua_rawcheckstack(L, 1);
			luaC_threadbarrier(L);
			L->top->value.gc = reinterpret_cast<GCObject*>(closure);
			L->top->tt = LUA_TFUNCTION;
			L->top++;

			lua_setfield(L, -2, key);
			lua_pop(L->global->mainthread, 1);
		}

		lua_setglobal(L, envobfuscate("debug").decrypt().c_str());
		lua_pop(L, lua_gettop(L));

		globals::RegisterGlobal(L, envobfuscate("getregistry").decrypt().c_str(), debug_getregistry);
		globals::RegisterGlobal(L, envobfuscate("getreg").decrypt().c_str(), debug_getregistry);


		globals::RegisterGlobal(L, envobfuscate("getinfo").decrypt().c_str(), debug_getinfo);

		globals::RegisterGlobal(L, envobfuscate("getregistry").decrypt().c_str(), debug_getregistry);
		globals::RegisterGlobal(L, envobfuscate("getreg").decrypt().c_str(), debug_getregistry);

		globals::RegisterGlobal(L, envobfuscate("getupvalues").decrypt().c_str(), debug_getupvalues);
		globals::RegisterGlobal(L, envobfuscate("getupvalue").decrypt().c_str(), debug_getupvalue);
		globals::RegisterGlobal(L, envobfuscate("setupvalue").decrypt().c_str(), debug_setupvalue);

		globals::RegisterGlobal(L, envobfuscate("getconstants").decrypt().c_str(), debug_getconstants);
		globals::RegisterGlobal(L, envobfuscate("getconstant").decrypt().c_str(), debug_getconstant);
		globals::RegisterGlobal(L, envobfuscate("setconstant").decrypt().c_str(), debug_setconstant);

		globals::RegisterGlobal(L, envobfuscate("getproto").decrypt().c_str(), debug_getproto);
		globals::RegisterGlobal(L, envobfuscate("getprotos").decrypt().c_str(), debug_getprotos);

		globals::RegisterGlobal(L, envobfuscate("getstack").decrypt().c_str(), debug_getstack);
		globals::RegisterGlobal(L, envobfuscate("setstack").decrypt().c_str(), debug_setstack);
	}
}