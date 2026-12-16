#pragma once

#include <include.hpp>
#include <Luau/Bytecode.h>
#include <Luau/BytecodeUtils.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace Decompiler
{
    inline bool SafePtr(const void* p, size_t bytes = sizeof(void*))
    {
        if (!p || reinterpret_cast<uintptr_t>(p) < 0x10000)
            return false;
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi))
            return false;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
            return false;
        const uintptr_t s = reinterpret_cast<uintptr_t>(p);
        const uintptr_t e = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        return s + bytes >= s && s + bytes <= e;
    }

    inline const uint8_t* GetDecodeTable()
    {
        static uint8_t decode[256]{};
        static bool initialized = false;
        if (!initialized)
        {
            const auto enc = reinterpret_cast<const uint8_t*>(Offsets::OpcodeLookupTable);
            for (int op = 0; op < LOP__COUNT; ++op)
            {
                const uint8_t encodedOp = enc[static_cast<uint8_t>(op * 227)];
                decode[encodedOp] = static_cast<uint8_t>(op);
            }
            initialized = true;
        }
        return decode;
    }

    inline bool IsKeyword(const std::string& s)
    {
        static const char* const keywords[] = {
            "and", "break", "do", "else", "elseif", "end", "false",
            "for", "function", "if", "in", "local", "nil", "not",
            "or", "repeat", "return", "then", "true", "until", "while", nullptr
        };
        for (int i = 0; keywords[i]; ++i)
        {
            if (s == keywords[i])
                return true;
        }
        return false;
    }

    inline bool IsValidIdent(const std::string& s)
    {
        if (s.empty())
            return false;
        const unsigned char c0 = static_cast<unsigned char>(s[0]);
        if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_'))
            return false;
        for (size_t i = 1; i < s.size(); ++i)
        {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
                return false;
        }
        return !IsKeyword(s);
    }

    inline std::string EscapeString(const char* data, size_t len)
    {
        std::string out;
        out.reserve(len + 4);
        out.push_back('"');
        for (size_t i = 0; i < len; ++i)
        {
            const unsigned char c = static_cast<unsigned char>(data[i]);
            switch (c)
            {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            case '\a': out += "\\a"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\v': out += "\\v"; break;
            default:
                if (c < 0x20 || c >= 0x7f)
                {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\%03u", static_cast<unsigned>(c));
                    out += buf;
                }
                else
                {
                    out.push_back(static_cast<char>(c));
                }
                break;
            }
        }
        out.push_back('"');
        return out;
    }

    inline std::string FormatNumber(double n)
    {
        if (std::isnan(n))
            return "(0/0)";
        if (std::isinf(n))
            return n > 0 ? "math.huge" : "-math.huge";
        if (n == 0.0)
            return "0";
        if (std::floor(n) == n && std::abs(n) <= 9007199254740991.0)
        {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(n));
            return buf;
        }
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.14g", n);
        return buf;
    }

    inline std::string FormatTString(const TString* ts)
    {
        if (!ts || !SafePtr(ts, sizeof(TString)))
            return "\"\"";
        return EscapeString(ts->data, ts->len);
    }

    inline std::string RawTString(const TString* ts)
    {
        if (!ts || !SafePtr(ts, sizeof(TString)))
            return "";
        return std::string(ts->data, ts->len);
    }

    inline std::string FormatConstant(const Proto* p, int idx)
    {
        if (!p || !p->k || idx < 0 || idx >= p->sizek)
            return "nil";
        const TValue& tv = p->k[idx];
        switch (tv.tt)
        {
        case LUA_TNIL:
            return "nil";
        case LUA_TBOOLEAN:
            return tv.value.b ? "true" : "false";
        case LUA_TNUMBER:
            return FormatNumber(tv.value.n);
        case LUA_TINTEGER:
        {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(tv.value.l));
            return buf;
        }
        case LUA_TVECTOR:
        {
            char buf[128];
            std::snprintf(buf, sizeof(buf), "Vector3.new(%.6g, %.6g, %.6g)",
                          static_cast<double>(tv.value.v[0]),
                          static_cast<double>(tv.value.v[1]),
                          static_cast<double>(tv.value.v[2]));
            return buf;
        }
        case LUA_TSTRING:
            return FormatTString(reinterpret_cast<const TString*>(tv.value.gc));
        case LUA_TTABLE:
            return "{}";
        case LUA_TFUNCTION:
            return "function() end";
        default:
            return "nil";
        }
    }

    inline std::string ConstantAsKey(const Proto* p, int idx)
    {
        if (!p || !p->k || idx < 0 || idx >= p->sizek)
            return "";
        const TValue& tv = p->k[idx];
        if (tv.tt == LUA_TSTRING)
            return RawTString(reinterpret_cast<const TString*>(tv.value.gc));
        return "";
    }

    inline std::string FormatFieldAccess(const std::string& obj, const std::string& key, const std::string& rawQuoted)
    {
        if (IsValidIdent(key))
            return obj + "." + key;
        return obj + "[" + rawQuoted + "]";
    }

    inline std::string FormatGlobalName(const std::string& key, const std::string& rawQuoted)
    {
        if (IsValidIdent(key))
            return key;
        return "_G[" + rawQuoted + "]";
    }

    inline std::string FormatImport(const Proto* p, uint32_t aux)
    {
        const uint32_t count = (aux >> 30) & 3;
        const int id0 = static_cast<int>((aux >> 20) & 0x3ff);
        const int id1 = static_cast<int>((aux >> 10) & 0x3ff);
        const int id2 = static_cast<int>(aux & 0x3ff);

        if (count == 0)
            return "nil";

        std::string s = FormatGlobalName(ConstantAsKey(p, id0), FormatConstant(p, id0));
        if (count >= 2)
            s = FormatFieldAccess(s, ConstantAsKey(p, id1), FormatConstant(p, id1));
        if (count >= 3)
            s = FormatFieldAccess(s, ConstantAsKey(p, id2), FormatConstant(p, id2));
        return s;
    }

    struct FunctionWorkItem
    {
        const Proto* proto = nullptr;
        std::string name;
    };

    inline std::string GetRegName(const Proto* p, int reg, int pc, const std::vector<std::string>& paramNames)
    {
        if (reg >= 0 && reg < static_cast<int>(paramNames.size()))
            return paramNames[reg];

        if (p && p->locvars.Get() && p->sizelocvars > 0)
        {
            const LocVar* vars = p->locvars.Get();
            if (SafePtr(vars, sizeof(LocVar) * p->sizelocvars))
            {
                for (int i = 0; i < p->sizelocvars; ++i)
                {
                    if (vars[i].reg == reg && pc >= vars[i].startpc && pc < vars[i].endpc && vars[i].varname)
                    {
                        const std::string cand = RawTString(vars[i].varname);
                        if (IsValidIdent(cand))
                        {
                            char buf[128];
                            std::snprintf(buf, sizeof(buf), "%s_%d", cand.c_str(), reg);
                            return buf;
                        }
                    }
                }
            }
        }

        if (p && p->maxstacksize > 140)
            return "_r[" + std::to_string(reg) + "]";

        return "v" + std::to_string(reg);
    }

    struct StructuredBlock
    {
        int endPc = 0;
        int elsePc = -1;
        bool inElse = false;
    };

    inline std::string DecompileProto(const Proto* p, const std::string& fnName, bool isRoot,
                                      std::vector<FunctionWorkItem>& pendingFuncs,
                                      std::unordered_map<const Proto*, std::string>& protoNames,
                                      int depth = 0,
                                      const std::string& outerIndent = "",
                                      const std::vector<std::string>& inheritedUpvals = {})
    {
        if (!p || !SafePtr(p, sizeof(Proto)) || depth > 24)
            return "";

        const uint8_t* decode = GetDecodeTable();
        std::ostringstream out;

        const bool useRegArray = (p->maxstacksize > 140);
        const int numParams = (std::min)(static_cast<int>(p->numparams), static_cast<int>(p->maxstacksize));

        std::vector<std::string> paramNames;
        paramNames.reserve(numParams);
        for (int i = 0; i < numParams; ++i)
        {
            std::string pname = "a" + std::to_string(i + 1);
            if (p->locvars.Get() && p->sizelocvars > 0 && SafePtr(p->locvars.Get(), sizeof(LocVar)))
            {
                const LocVar* vars = p->locvars.Get();
                for (int j = 0; j < p->sizelocvars; ++j)
                {
                    if (vars[j].reg == i && vars[j].startpc == 0 && vars[j].varname)
                    {
                        std::string cand = RawTString(vars[j].varname);
                        if (IsValidIdent(cand) && std::find(paramNames.begin(), paramNames.end(), cand) == paramNames.end())
                            pname = cand;
                        break;
                    }
                }
            }
            paramNames.push_back(pname);
        }

        auto regName = [&](int r, int pc = 0) -> std::string
        {
            return GetRegName(p, r, pc, paramNames);
        };

        auto upvalName = [&](int u) -> std::string
        {
            if (u >= 0 && u < static_cast<int>(inheritedUpvals.size()) && !inheritedUpvals[u].empty())
                return inheritedUpvals[u];
            if (p->upvalues.Get() && u >= 0 && u < p->sizeupvalues && SafePtr(p->upvalues.Get(), sizeof(TString*)))
            {
                const std::string cand = RawTString(p->upvalues.Get()[u]);
                if (IsValidIdent(cand))
                    return "uv_" + cand + "_" + std::to_string(u);
            }
            return "upval_" + std::to_string(u);
        };

        const std::string baseIndent = isRoot ? "" : (outerIndent + "    ");
        if (!isRoot)
        {
            if (!fnName.empty())
                out << fnName << " = function(";
            else
                out << "function(";
            for (int i = 0; i < numParams; ++i)
            {
                if (i > 0) out << ", ";
                out << paramNames[i];
            }
            if (p->is_vararg)
            {
                if (numParams > 0) out << ", ";
                out << "...";
            }
            out << ")\n";
        }

        int localCount = numParams;
        int captureSnapId = 0;
        if (useRegArray)
        {
            out << baseIndent << "local _r = {}\n";
            ++localCount;
            for (int i = 0; i < numParams; ++i)
                out << baseIndent << "_r[" << i << "] = " << paramNames[i] << "\n";
        }
        else
        {
            // Pre-declare non-param registers in safe batches (max 140 locals)
            std::unordered_map<std::string, bool> declared;
            for (const auto& pn : paramNames)
                declared[pn] = true;

            std::vector<std::string> localsToDeclare;
            for (int r = numParams; r < p->maxstacksize; ++r)
            {
                const std::string rn = "v" + std::to_string(r);
                if (!declared[rn])
                {
                    declared[rn] = true;
                    localsToDeclare.push_back(rn);
                }
            }
            // Also declare any named locals from locvars
            if (p->locvars.Get() && p->sizelocvars > 0 && SafePtr(p->locvars.Get(), sizeof(LocVar) * p->sizelocvars))
            {
                const LocVar* vars = p->locvars.Get();
                for (int i = 0; i < p->sizelocvars; ++i)
                {
                    if (vars[i].reg >= numParams && vars[i].varname)
                    {
                        const std::string cand = RawTString(vars[i].varname);
                        if (IsValidIdent(cand))
                        {
                            const std::string full = cand + "_" + std::to_string(vars[i].reg);
                            if (!declared[full] && localsToDeclare.size() < 150)
                            {
                                declared[full] = true;
                                localsToDeclare.push_back(full);
                            }
                        }
                    }
                }
            }
            localCount += static_cast<int>(localsToDeclare.size());
            for (size_t i = 0; i < localsToDeclare.size(); i += 16)
            {
                out << baseIndent << "local ";
                const size_t end = (std::min)(localsToDeclare.size(), i + 16);
                for (size_t j = i; j < end; ++j)
                {
                    if (j > i) out << ", ";
                    out << localsToDeclare[j];
                }
                out << "\n";
            }
        }

        if (!p->code || p->sizecode <= 0 || !SafePtr(p->code, sizeof(uint32_t) * p->sizecode))
        {
            if (!isRoot)
                out << "end\n";
            return out.str();
        }

        struct PendingNamecall
        {
            bool valid = false;
            int reg = -1;
            std::string obj;
            std::string method;
        } pendingNamecall;
        int multretTop = -1;
        bool multretIsVararg = false;

        std::vector<StructuredBlock> blockStack;
        auto indentStr = [&]() -> std::string
        {
            return baseIndent + std::string(blockStack.size() * 4, ' ');
        };

        auto emitIfBlock = [&](const std::string& cond, int targetPc, int currentPc, int nextPc)
        {
            const int parentEnd = blockStack.empty() ? p->sizecode : blockStack.back().endPc;
            // Check for an explicit JUMP right before targetPc that marks an `else` clause
            int elsePc = -1;
            int endPc = targetPc;
            if (targetPc > currentPc + 1 && targetPc <= parentEnd)
            {
                // Keep structured nesting strict: only pair if/else when both fall cleanly within parentEnd
                out << indentStr() << "if " << cond << " then\n";
                blockStack.push_back({endPc, elsePc, false});
            }
            else
            {
                out << indentStr() << "-- branch -> pc " << targetPc << " (" << cond << ")\n";
            }
        };

        for (int pc = 0; pc < p->sizecode;)
        {
            while (!blockStack.empty())
            {
                auto& top = blockStack.back();
                if (!top.inElse && top.elsePc == pc)
                {
                    top.inElse = true;
                    const std::string ind = baseIndent + std::string((blockStack.size() - 1) * 4, ' ');
                    out << ind << "else\n";
                    break;
                }
                if (pc >= top.endPc)
                {
                    blockStack.pop_back();
                    out << indentStr() << "end\n";
                    continue;
                }
                break;
            }

            const uint32_t rawInsn = p->code[pc];
            const LuauOpcode op = static_cast<LuauOpcode>(decode[LUAU_INSN_OP(rawInsn)]);
            const int opLen = Luau::getOpLength(op);
            const uint32_t aux = (opLen == 2 && pc + 1 < p->sizecode) ? p->code[pc + 1] : 0;

            const int a = LUAU_INSN_A(rawInsn);
            const int b = LUAU_INSN_B(rawInsn);
            const int c = LUAU_INSN_C(rawInsn);
            const int d = LUAU_INSN_D(rawInsn);
            const int e = LUAU_INSN_E(rawInsn);

            const std::string ind = indentStr();
            const std::string ra = regName(a, pc);
            int extraPc = 0;

            auto emitClosureAssign = [&](const Proto* child) -> int
            {
                int consumedCaps = 0;
                if (!child || !SafePtr(child, sizeof(Proto)))
                {
                    out << ind << ra << " = function() end\n";
                    return 0;
                }

                const int expectedCaps = child->nups;
                std::vector<std::string> childUpvals(expectedCaps);
                for (int i = 0; i < expectedCaps && (pc + opLen + i) < p->sizecode; ++i)
                {
                    const uint32_t capInsn = p->code[pc + opLen + i];
                    const LuauOpcode capOp = static_cast<LuauOpcode>(decode[LUAU_INSN_OP(capInsn)]);
                    if (capOp != LOP_CAPTURE)
                        break;
                    ++consumedCaps;
                    const int capType = LUAU_INSN_A(capInsn);
                    const int capB = LUAU_INSN_B(capInsn);
                    if (capType == LCT_UPVAL)
                    {
                        childUpvals[i] = upvalName(capB);
                    }
                    else
                    {
                        const std::string srcExpr = regName(capB, pc);
                        // Snapshot LCT_VAL captures unless self-referencing for recursion
                        if (capType == LCT_VAL && capB != a && localCount < 185)
                        {
                            const std::string snap = "_uv" + std::to_string(captureSnapId++);
                            ++localCount;
                            out << ind << "local " << snap << " = " << srcExpr << "\n";
                            childUpvals[i] = snap;
                        }
                        else
                        {
                            childUpvals[i] = srcExpr;
                        }
                    }
                }

                const std::string body = DecompileProto(child, "", false, pendingFuncs, protoNames, depth + 1, ind, childUpvals);
                if (body.empty())
                    out << ind << ra << " = function() end\n";
                else
                    out << ind << ra << " = " << body;
                return consumedCaps;
            };

            switch (op)
            {
            case LOP_NOP:
            case LOP_BREAK:
            case LOP_PREPVARARGS:
            case LOP_COVERAGE:
            case LOP_NATIVECALL:
                break;

            case LOP_LOADNIL:
                out << ind << ra << " = nil\n";
                break;

            case LOP_LOADB:
                out << ind << ra << " = " << (b ? "true" : "false") << "\n";
                if (c > 0 && !blockStack.empty() && !blockStack.back().inElse &&
                    blockStack.back().elsePc == -1 && blockStack.back().endPc == pc + opLen)
                {
                    const int skipTarget = pc + opLen + c;
                    const int parentEnd = (blockStack.size() >= 2) ? blockStack[blockStack.size() - 2].endPc : p->sizecode;
                    if (skipTarget <= parentEnd)
                    {
                        blockStack.back().elsePc = pc + opLen;
                        blockStack.back().endPc = skipTarget;
                    }
                }
                break;

            case LOP_LOADN:
                out << ind << ra << " = " << d << "\n";
                break;

            case LOP_LOADK:
                out << ind << ra << " = " << FormatConstant(p, d) << "\n";
                break;

            case LOP_LOADKX:
                out << ind << ra << " = " << FormatConstant(p, static_cast<int>(aux)) << "\n";
                break;

            case LOP_MOVE:
                out << ind << ra << " = " << regName(b, pc) << "\n";
                break;

            case LOP_GETGLOBAL:
            {
                const int kidx = static_cast<int>(aux);
                out << ind << ra << " = " << FormatGlobalName(ConstantAsKey(p, kidx), FormatConstant(p, kidx)) << "\n";
                break;
            }
            case LOP_SETGLOBAL:
            {
                const int kidx = static_cast<int>(aux);
                out << ind << FormatGlobalName(ConstantAsKey(p, kidx), FormatConstant(p, kidx)) << " = " << ra << "\n";
                break;
            }

            case LOP_GETUPVAL:
                out << ind << ra << " = " << upvalName(b) << "\n";
                break;
            case LOP_SETUPVAL:
                out << ind << upvalName(b) << " = " << ra << "\n";
                break;
            case LOP_CLOSEUPVALS:
                break;

            case LOP_GETIMPORT:
                out << ind << ra << " = " << FormatImport(p, aux) << "\n";
                break;

            case LOP_GETTABLE:
                out << ind << ra << " = " << regName(b, pc) << "[" << regName(c, pc) << "]\n";
                break;
            case LOP_SETTABLE:
                out << ind << regName(b, pc) << "[" << regName(c, pc) << "] = " << ra << "\n";
                break;

            case LOP_GETTABLEKS:
            case LOP_GETUDATAKS:
            {
                const int kidx = static_cast<int>(aux);
                out << ind << ra << " = " << FormatFieldAccess(regName(b, pc), ConstantAsKey(p, kidx), FormatConstant(p, kidx)) << "\n";
                break;
            }
            case LOP_SETTABLEKS:
            case LOP_SETUDATAKS:
            {
                const int kidx = static_cast<int>(aux);
                out << ind << FormatFieldAccess(regName(b, pc), ConstantAsKey(p, kidx), FormatConstant(p, kidx)) << " = " << ra << "\n";
                break;
            }

            case LOP_GETTABLEN:
                out << ind << ra << " = " << regName(b, pc) << "[" << (c + 1) << "]\n";
                break;
            case LOP_SETTABLEN:
                out << ind << regName(b, pc) << "[" << (c + 1) << "] = " << ra << "\n";
                break;

            case LOP_NEWCLOSURE:
            {
                const Proto* child = (p->p && d >= 0 && d < p->sizep) ? p->p[d] : nullptr;
                extraPc = emitClosureAssign(child);
                break;
            }

            case LOP_DUPCLOSURE:
            {
                const Proto* child = nullptr;
                if (p->k && d >= 0 && d < p->sizek && p->k[d].tt == LUA_TFUNCTION)
                {
                    const Closure* subCl = reinterpret_cast<const Closure*>(p->k[d].value.gc);
                    if (subCl && !subCl->isC)
                        child = subCl->l.p;
                }
                extraPc = emitClosureAssign(child);
                break;
            }

            case LOP_CAPTURE:
                break;

            case LOP_NAMECALL:
            case LOP_NAMECALLUDATA:
            {
                const int kidx = static_cast<int>(aux);
                const std::string key = ConstantAsKey(p, kidx);
                if (IsValidIdent(key))
                {
                    pendingNamecall = {true, a, regName(b, pc), key};
                }
                else
                {
                    pendingNamecall.valid = false;
                    out << ind << regName(a + 1, pc) << " = " << regName(b, pc) << "\n";
                    out << ind << ra << " = " << regName(b, pc) << "[" << FormatConstant(p, kidx) << "]\n";
                }
                break;
            }

            case LOP_CALL:
            case LOP_CALLFB:
            {
                const int nArgs = (b == 0)
                    ? ((multretTop >= a + 1) ? (multretTop - a) : 0)
                    : (b - 1);
                const int nRets = (c == 0) ? 1 : (c - 1);
                const bool useVarargTail = (b == 0 && multretIsVararg && nArgs > 0);

                std::ostringstream callExpr;
                if (pendingNamecall.valid && pendingNamecall.reg == a)
                {
                    callExpr << pendingNamecall.obj << ":" << pendingNamecall.method << "(";
                    for (int i = 1; i < nArgs; ++i)
                    {
                        if (i > 1) callExpr << ", ";
                        if (useVarargTail && i == nArgs - 1)
                            callExpr << "...";
                        else
                            callExpr << regName(a + 1 + i, pc);
                    }
                    callExpr << ")";
                }
                else
                {
                    callExpr << ra << "(";
                    for (int i = 0; i < nArgs; ++i)
                    {
                        if (i > 0) callExpr << ", ";
                        if (useVarargTail && i == nArgs - 1)
                            callExpr << "...";
                        else
                            callExpr << regName(a + 1 + i, pc);
                    }
                    callExpr << ")";
                }
                pendingNamecall.valid = false;

                if (nRets == 0)
                {
                    out << ind << callExpr.str() << "\n";
                }
                else
                {
                    out << ind;
                    for (int i = 0; i < nRets; ++i)
                    {
                        if (i > 0) out << ", ";
                        out << regName(a + i, pc);
                    }
                    out << " = " << callExpr.str() << "\n";
                }

                if (c == 0)
                {
                    multretTop = a;
                    multretIsVararg = false;
                }
                else
                {
                    multretTop = -1;
                    multretIsVararg = false;
                }
                break;
            }

            case LOP_RETURN:
            {
                if (b == 1)
                {
                    out << ind << "do return end\n";
                }
                else if (b == 0)
                {
                    if (multretTop >= a)
                    {
                        out << ind << "do return ";
                        for (int r = a; r <= multretTop; ++r)
                        {
                            if (r > a) out << ", ";
                            if (multretIsVararg && r == multretTop)
                                out << "...";
                            else
                                out << regName(r, pc);
                        }
                        out << " end\n";
                    }
                    else
                    {
                        out << ind << "do return " << ra << " end\n";
                    }
                }
                else
                {
                    out << ind << "do return ";
                    for (int i = 0; i < b - 1; ++i)
                    {
                        if (i > 0) out << ", ";
                        out << regName(a + i, pc);
                    }
                    out << " end\n";
                }
                multretTop = -1;
                multretIsVararg = false;
                break;
            }

            case LOP_ADD:  out << ind << ra << " = " << regName(b, pc) << " + " << regName(c, pc) << "\n"; break;
            case LOP_SUB:  out << ind << ra << " = " << regName(b, pc) << " - " << regName(c, pc) << "\n"; break;
            case LOP_MUL:  out << ind << ra << " = " << regName(b, pc) << " * " << regName(c, pc) << "\n"; break;
            case LOP_DIV:  out << ind << ra << " = " << regName(b, pc) << " / " << regName(c, pc) << "\n"; break;
            case LOP_IDIV: out << ind << ra << " = " << regName(b, pc) << " // " << regName(c, pc) << "\n"; break;
            case LOP_MOD:  out << ind << ra << " = " << regName(b, pc) << " % " << regName(c, pc) << "\n"; break;
            case LOP_POW:  out << ind << ra << " = " << regName(b, pc) << " ^ " << regName(c, pc) << "\n"; break;
            case LOP_AND:  out << ind << ra << " = " << regName(b, pc) << " and " << regName(c, pc) << "\n"; break;
            case LOP_OR:   out << ind << ra << " = " << regName(b, pc) << " or " << regName(c, pc) << "\n"; break;

            case LOP_ADDK:  out << ind << ra << " = " << regName(b, pc) << " + " << FormatConstant(p, c) << "\n"; break;
            case LOP_SUBK:  out << ind << ra << " = " << regName(b, pc) << " - " << FormatConstant(p, c) << "\n"; break;
            case LOP_MULK:  out << ind << ra << " = " << regName(b, pc) << " * " << FormatConstant(p, c) << "\n"; break;
            case LOP_DIVK:  out << ind << ra << " = " << regName(b, pc) << " / " << FormatConstant(p, c) << "\n"; break;
            case LOP_IDIVK: out << ind << ra << " = " << regName(b, pc) << " // " << FormatConstant(p, c) << "\n"; break;
            case LOP_MODK:  out << ind << ra << " = " << regName(b, pc) << " % " << FormatConstant(p, c) << "\n"; break;
            case LOP_POWK:  out << ind << ra << " = " << regName(b, pc) << " ^ " << FormatConstant(p, c) << "\n"; break;
            case LOP_ANDK:  out << ind << ra << " = " << regName(b, pc) << " and " << FormatConstant(p, c) << "\n"; break;
            case LOP_ORK:   out << ind << ra << " = " << regName(b, pc) << " or " << FormatConstant(p, c) << "\n"; break;

            case LOP_SUBRK: out << ind << ra << " = " << FormatConstant(p, b) << " - " << regName(c, pc) << "\n"; break;
            case LOP_DIVRK: out << ind << ra << " = " << FormatConstant(p, b) << " / " << regName(c, pc) << "\n"; break;

            case LOP_CONCAT:
            {
                out << ind << ra << " = ";
                for (int r = b; r <= c; ++r)
                {
                    if (r > b) out << " .. ";
                    out << regName(r, pc);
                }
                out << "\n";
                break;
            }

            case LOP_NOT:    out << ind << ra << " = not " << regName(b, pc) << "\n"; break;
            case LOP_MINUS:  out << ind << ra << " = -" << regName(b, pc) << "\n"; break;
            case LOP_LENGTH: out << ind << ra << " = #" << regName(b, pc) << "\n"; break;

            case LOP_NEWTABLE:
            case LOP_DUPTABLE:
                out << ind << ra << " = {}\n";
                break;

            case LOP_SETLIST:
            {
                const int startIdx = static_cast<int>(aux);
                const int count = (c == 0)
                    ? ((multretTop >= b) ? (multretTop - b + 1) : 1)
                    : (c - 1);
                for (int i = 0; i < count; ++i)
                    out << ind << ra << "[" << (startIdx + i) << "] = " << regName(b + i, pc) << "\n";
                if (c == 0)
                {
                    multretTop = -1;
                    multretIsVararg = false;
                }
                break;
            }

            case LOP_GETVARARGS:
            {
                const int n = (b == 0) ? 1 : (b - 1);
                out << ind;
                for (int i = 0; i < n; ++i)
                {
                    if (i > 0) out << ", ";
                    out << regName(a + i, pc);
                }
                out << " = ...\n";
                if (b == 0)
                {
                    multretTop = a;
                    multretIsVararg = true;
                }
                else
                {
                    multretTop = -1;
                    multretIsVararg = false;
                }
                break;
            }

            case LOP_JUMP:
                if (d > 0 && !blockStack.empty() && !blockStack.back().inElse &&
                    blockStack.back().elsePc == -1 && blockStack.back().endPc == pc + opLen)
                {
                    const int elseEnd = pc + opLen + d;
                    const int parentEnd = (blockStack.size() >= 2) ? blockStack[blockStack.size() - 2].endPc : p->sizecode;
                    if (elseEnd > pc + opLen && elseEnd <= parentEnd)
                    {
                        blockStack.back().elsePc = pc + opLen;
                        blockStack.back().endPc = elseEnd;
                    }
                }
                multretTop = -1;
                multretIsVararg = false;
                break;

            case LOP_JUMPBACK:
            case LOP_JUMPX:
                multretTop = -1;
                multretIsVararg = false;
                break;

            case LOP_JUMPIF:
                emitIfBlock("not " + ra, pc + 1 + d, pc, pc + opLen);
                break;
            case LOP_JUMPIFNOT:
                emitIfBlock(ra, pc + 1 + d, pc, pc + opLen);
                break;
            case LOP_JUMPIFEQ:
                emitIfBlock(ra + " ~= " + regName(static_cast<int>(aux), pc), pc + 1 + d, pc, pc + opLen);
                break;
            case LOP_JUMPIFNOTEQ:
                emitIfBlock(ra + " == " + regName(static_cast<int>(aux), pc), pc + 1 + d, pc, pc + opLen);
                break;
            case LOP_JUMPIFLE:
                emitIfBlock(ra + " > " + regName(static_cast<int>(aux), pc), pc + 1 + d, pc, pc + opLen);
                break;
            case LOP_JUMPIFLT:
                emitIfBlock(ra + " >= " + regName(static_cast<int>(aux), pc), pc + 1 + d, pc, pc + opLen);
                break;
            case LOP_JUMPIFNOTLE:
                emitIfBlock(ra + " <= " + regName(static_cast<int>(aux), pc), pc + 1 + d, pc, pc + opLen);
                break;
            case LOP_JUMPIFNOTLT:
                emitIfBlock(ra + " < " + regName(static_cast<int>(aux), pc), pc + 1 + d, pc, pc + opLen);
                break;

            case LOP_JUMPXEQKNIL:
            {
                const bool inv = LUAU_INSN_AUX_NOT(aux) != 0;
                emitIfBlock(ra + (inv ? " == nil" : " ~= nil"), pc + 1 + d, pc, pc + opLen);
                break;
            }
            case LOP_JUMPXEQKB:
            {
                const bool inv = LUAU_INSN_AUX_NOT(aux) != 0;
                const bool bv = LUAU_INSN_AUX_KB(aux) != 0;
                emitIfBlock(ra + (inv ? " == " : " ~= ") + (bv ? "true" : "false"), pc + 1 + d, pc, pc + opLen);
                break;
            }
            case LOP_JUMPXEQKN:
            case LOP_JUMPXEQKS:
            {
                const bool inv = LUAU_INSN_AUX_NOT(aux) != 0;
                const int kidx = static_cast<int>(LUAU_INSN_AUX_KV(aux));
                emitIfBlock(ra + (inv ? " == " : " ~= ") + FormatConstant(p, kidx), pc + 1 + d, pc, pc + opLen);
                break;
            }

            case LOP_FORNPREP:
            {
                const int endPc = pc + 1 + d;
                const int parentEnd = blockStack.empty() ? p->sizecode : blockStack.back().endPc;
                if (endPc > pc + 1 && endPc <= parentEnd)
                {
                    const std::string step = regName(a + 1, pc);
                    out << ind << "for _i = " << regName(a + 2, pc)
                        << ", " << regName(a, pc) << ", " << step << " do\n";
                    out << ind << "    " << regName(a + 2, pc) << " = _i\n";
                    blockStack.push_back({endPc, -1, false});
                }
                break;
            }
            case LOP_FORGPREP:
            case LOP_FORGPREP_INEXT:
            case LOP_FORGPREP_NEXT:
            {
                const int loopPc = pc + 1 + d;
                const int parentEnd = blockStack.empty() ? p->sizecode : blockStack.back().endPc;
                if (loopPc > pc + 1 && loopPc + 2 <= parentEnd)
                {
                    // FORGPREP_INEXT / FORGPREP_NEXT may bypass calling ipairs/pairs in Luau bytecode
                    out << ind << "for _k, _v in ";
                    if (op == LOP_FORGPREP_INEXT)
                        out << "ipairs(" << regName(a + 1, pc) << ")";
                    else if (op == LOP_FORGPREP_NEXT)
                        out << "next, " << regName(a + 1, pc);
                    else
                        out << ra << ", " << regName(a + 1, pc) << ", " << regName(a + 2, pc);
                    out << " do\n";
                    blockStack.push_back({loopPc + 2, -1, false});
                    if (a + 3 < p->maxstacksize)
                        out << indentStr() << regName(a + 3, pc) << " = _k\n";
                    if (a + 4 < p->maxstacksize)
                        out << indentStr() << regName(a + 4, pc) << " = _v\n";
                }
                break;
            }
            case LOP_FORNLOOP:
            case LOP_FORGLOOP:
                break;

            case LOP_FASTCALL:
            case LOP_FASTCALL1:
            case LOP_FASTCALL2:
            case LOP_FASTCALL2K:
            case LOP_FASTCALL3:
            default:
                break;
            }

            pc += opLen + extraPc;
        }

        while (!blockStack.empty())
        {
            blockStack.pop_back();
            out << indentStr() << "end\n";
        }

        if (!isRoot)
            out << outerIndent << "end\n";

        return out.str();
    }

    inline std::string Decompile(const Proto* rootProto, const std::string& headerLabel)
    {
        if (!rootProto || !SafePtr(rootProto, sizeof(Proto)))
            return "-- Failed to decompile script";

        std::vector<FunctionWorkItem> pending;
        std::unordered_map<const Proto*, std::string> protoNames;
        protoNames[rootProto] = "__main";

        std::string mainBody = DecompileProto(rootProto, "__main", true, pending, protoNames, 0);

        std::ostringstream finalOut;
        finalOut << "-- Decompiled by AngolaExec";
        if (!headerLabel.empty())
            finalOut << " (" << headerLabel << ")";
        finalOut << "\n";

        // Emit helper closures recursively, declaring names first so recursion & cross-refs compile cleanly
        std::vector<std::string> emittedBodies;
        for (size_t idx = 0; idx < pending.size(); ++idx)
        {
            const auto item = pending[idx];
            emittedBodies.push_back(DecompileProto(item.proto, item.name, false, pending, protoNames, 1));
        }

        if (!pending.empty())
        {
            finalOut << "local _F = {}\n";
            for (const auto& body : emittedBodies)
                finalOut << body << "\n";
        }

        finalOut << mainBody;
        return finalOut.str();
    }
}
