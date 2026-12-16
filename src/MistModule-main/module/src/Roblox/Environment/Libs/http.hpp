#pragma once
#include <include.hpp>

#pragma comment(lib, "bcrypt.lib")

enum RequestMethods
{
    H_GET,
    H_HEAD,
    H_POST,
    H_PUT,
    H_DELETE,
    H_OPTIONS
};

inline std::map<std::string, RequestMethods> RequestMethodMap = {
    { obfuscate("get").decrypt().c_str(),     H_GET },
    { obfuscate("head").decrypt().c_str(),    H_HEAD },
    { obfuscate("post").decrypt().c_str(),    H_POST },
    { obfuscate("put").decrypt().c_str(),     H_PUT },
    { obfuscate("delete").decrypt().c_str(),  H_DELETE },
    { obfuscate("options").decrypt().c_str(), H_OPTIONS }
};

namespace Http
{
    inline std::optional<std::string> GetHardwareFingerprint()
    {
        std::string material;

        HW_PROFILE_INFOA hwProfileInfo{};
        if (GetCurrentHwProfileA(&hwProfileInfo))
            material = hwProfileInfo.szHwProfileGuid;

        char computerName[MAX_COMPUTERNAME_LENGTH + 1]{};
        DWORD nameLength = sizeof(computerName);
        if (GetComputerNameA(computerName, &nameLength))
        {
            if (!material.empty())
                material += "|";
            material += computerName;
        }

        DWORD volumeSerial = 0;
        if (GetVolumeInformationA(obfuscate("C:\\").decrypt().c_str(), nullptr, 0, &volumeSerial, nullptr, nullptr, nullptr, 0))
        {
            if (!material.empty())
                material += "|";
            material += std::to_string(volumeSerial);
        }

        if (material.empty())
            return std::nullopt;

        BCRYPT_ALG_HANDLE algorithm = nullptr;
        BCRYPT_HASH_HANDLE hash = nullptr;

        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
            return std::nullopt;

        DWORD hashLength = 0;
        DWORD objectLength = 0;
        DWORD bytesDone = 0;

        if (!BCRYPT_SUCCESS(BCryptGetProperty(algorithm, BCRYPT_HASH_LENGTH,
            reinterpret_cast<PUCHAR>(&hashLength), sizeof(hashLength), &bytesDone, 0)) ||
            !BCRYPT_SUCCESS(BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength), &bytesDone, 0)))
        {
            BCryptCloseAlgorithmProvider(algorithm, 0);
            return std::nullopt;
        }

        std::vector<BYTE> hashObject(objectLength);
        std::vector<BYTE> digest(hashLength);

        if (!BCRYPT_SUCCESS(BCryptCreateHash(algorithm, &hash, hashObject.data(), objectLength, nullptr, 0, 0)))
        {
            BCryptCloseAlgorithmProvider(algorithm, 0);
            return std::nullopt;
        }

        BCryptHashData(hash, reinterpret_cast<PUCHAR>(material.data()), static_cast<ULONG>(material.size()), 0);
        BCryptFinishHash(hash, digest.data(), hashLength, 0);
        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(algorithm, 0);

        std::string result(hashLength * 2, '\0');
        for (DWORD i = 0; i < hashLength; ++i)
            std::snprintf(&result[i * 2], 3, "%02x", digest[i]);

        return result;
    }

    inline int HttpGet(lua_State* luaState)
    {
        std::string url;
        if (!lua_isstring(luaState, 1))
        {
            luaL_checkstring(luaState, 2);
            url = lua_tostring(luaState, 2);
        }
        else
        {
            url = lua_tostring(luaState, 1);
        }

        if (url.find(obfuscate("http://").decrypt().c_str()) != 0 &&
            url.find(obfuscate("https://").decrypt().c_str()) != 0)
        {
            luaL_argerror(luaState, 2, obfuscate("Invalid protocol (expected 'http://' or 'https://')").decrypt().c_str());
            return 0;
        }

        std::string gameId;
        lua_getglobal(luaState, envobfuscate("game").decrypt().c_str());
        if (lua_istable(luaState, -1))
        {
            lua_getfield(luaState, -1, envobfuscate("GameId").decrypt().c_str());
            if (lua_isstring(luaState, -1))
                gameId = lua_tostring(luaState, -1);
            lua_pop(luaState, 1);
        }
        lua_pop(luaState, 1);

        std::string placeId;
        lua_getglobal(luaState, envobfuscate("game").decrypt().c_str());
        if (lua_istable(luaState, -1))
        {
            lua_getfield(luaState, -1, envobfuscate("PlaceId").decrypt().c_str());
            if (lua_isstring(luaState, -1))
                placeId = lua_tostring(luaState, -1);
            lua_pop(luaState, 1);
        }
        lua_pop(luaState, 1);

        auto hwid = GetHardwareFingerprint();

        cpr::Header headers;
        nlohmann::json sessionIdJson;
        sessionIdJson["GameId"] = gameId;
        sessionIdJson["PlaceId"] = placeId;

        headers.insert({ obfuscate("User-Agent").decrypt().c_str(),          obfuscate("AngolaExec/1.0.0").decrypt().c_str() });
        headers.insert({ obfuscate("Roblox-Session-Id").decrypt().c_str(),   sessionIdJson.dump() });
        headers.insert({ obfuscate("Roblox-Place-Id").decrypt().c_str(),     placeId });
        headers.insert({ obfuscate("Roblox-Game-Id").decrypt().c_str(),      gameId });
        headers.insert({ obfuscate("Exploit-Identifier").decrypt().c_str(),  obfuscate("AngolaExec").decrypt().c_str() });
        headers.insert({ obfuscate("Exploit-Guid").decrypt().c_str(),        hwid.value_or(obfuscate("Unknown").decrypt().c_str()) });
        headers.insert({ obfuscate("AngolaExec-Fingerprint").decrypt().c_str(), hwid.value_or(obfuscate("Unknown").decrypt().c_str()) });
        headers.insert({ obfuscate("Accept").decrypt().c_str(),              obfuscate("*/*").decrypt().c_str() });

        return Yielding::YieldExecution(luaState, [url, headers]() -> std::function<int(lua_State*)>
            {
                cpr::Response result;
                try
                {
                    result = cpr::Get(cpr::Url{ url }, cpr::Header(headers), cpr::Timeout{ std::chrono::seconds{ 10 } }, cpr::VerifySsl{ false });
                }
                catch (const std::exception& ex)
                {
                    std::string err = obfuscate("HttpGet failed: ").decrypt().c_str();
                    err += ex.what();
                    return [err](lua_State* L) -> int
                        {
                            lua_pushstring(L, err.c_str());
                            return 1;
                        };
                }
                catch (...)
                {
                    return [](lua_State* L) -> int
                        {
                            lua_pushstring(L, obfuscate("HttpGet failed: unknown exception").decrypt().c_str());
                            return 1;
                        };
                }

                return [result, url](lua_State* L) -> int
                    {
                        if (result.error.code != cpr::ErrorCode::OK)
                        {
                            std::string err = obfuscate("HttpGet failed: ").decrypt().c_str();
                            err += result.error.message;
                            err += obfuscate(", Code: ").decrypt().c_str();
                            err += std::to_string(result.status_code);
                            lua_pushstring(L, err.c_str());
                            return 1;
                        }

                        if (result.status_code != 200)
                        {
                            std::string err = obfuscate("HttpGet returned status: ").decrypt().c_str();
                            err += std::to_string(result.status_code);
                            err += obfuscate(", Error: ").decrypt().c_str();
                            err += result.error.message;
                            lua_pushstring(L, err.c_str());
                            return 1;
                        }

                        lua_pushlstring(L, result.text.data(), result.text.size());
                        return 1;
                    };
            });
    }

    inline int request(lua_State* luaState)
    {
        luaL_checktype(luaState, 1, LUA_TTABLE);

        lua_getfield(luaState, 1, envobfuscate("Url").decrypt().c_str());
        if (!lua_isstring(luaState, -1))
            luaL_error(luaState, obfuscate("Missing or invalid 'Url'").decrypt().c_str());

        std::string url = lua_tostring(luaState, -1);
        lua_pop(luaState, 1);

        if (url.find(obfuscate("http://").decrypt().c_str()) != 0 &&
            url.find(obfuscate("https://").decrypt().c_str()) != 0)
        {
            luaL_error(luaState, obfuscate("Invalid protocol (expected 'http://' or 'https://')").decrypt().c_str());
            return 0;
        }

        auto method = H_GET;
        lua_getfield(luaState, 1, envobfuscate("Method").decrypt().c_str());
        if (lua_isstring(luaState, -1))
        {
            std::string methodStr = lua_tostring(luaState, -1);
            std::transform(methodStr.begin(), methodStr.end(), methodStr.begin(), ::tolower);
            if (!RequestMethodMap.count(methodStr))
                luaL_error(luaState, obfuscate("Invalid request method: '%s'").decrypt().c_str(), methodStr.c_str());
            method = RequestMethodMap[methodStr];
        }
        lua_pop(luaState, 1);

        cpr::Header headers;
        lua_getfield(luaState, 1, envobfuscate("Headers").decrypt().c_str());
        if (lua_istable(luaState, -1))
        {
            lua_pushnil(luaState);
            while (lua_next(luaState, -2))
            {
                if (!lua_isstring(luaState, -2) || !lua_isstring(luaState, -1))
                    luaL_error(luaState, obfuscate("'Headers' must have string keys/values").decrypt().c_str());

                std::string key = lua_tostring(luaState, -2);
                if (_stricmp(key.c_str(), envobfuscate("Content-Length").decrypt().c_str()) == 0)
                    luaL_error(luaState, obfuscate("'Content-Length' cannot be overwritten").decrypt().c_str());

                headers[key] = lua_tostring(luaState, -1);
                lua_pop(luaState, 1);
            }
        }
        lua_pop(luaState, 1);

        cpr::Cookies cookies;
        lua_getfield(luaState, 1, envobfuscate("Cookies").decrypt().c_str());
        if (lua_istable(luaState, -1))
        {
            lua_pushnil(luaState);
            while (lua_next(luaState, -2))
            {
                if (!lua_isstring(luaState, -2) || !lua_isstring(luaState, -1))
                    luaL_error(luaState, obfuscate("'Cookies' must have string keys/values").decrypt().c_str());
                cookies[lua_tostring(luaState, -2)] = lua_tostring(luaState, -1);
                lua_pop(luaState, 1);
            }
        }
        lua_pop(luaState, 1);

        std::string body;
        lua_getfield(luaState, 1, envobfuscate("Body").decrypt().c_str());
        if (lua_isstring(luaState, -1))
        {
            if (method == H_GET || method == H_HEAD)
                luaL_error(luaState, obfuscate("'Body' is not allowed for GET/HEAD requests").decrypt().c_str());
            body = lua_tostring(luaState, -1);
        }
        lua_pop(luaState, 1);

        long long timeoutMs = 10000;
        lua_getfield(luaState, 1, envobfuscate("Timeout").decrypt().c_str());
        if (lua_isnumber(luaState, -1))
        {
            double timeoutSec = lua_tonumber(luaState, -1);
            if (timeoutSec <= 0)
                luaL_error(luaState, obfuscate("'Timeout' must be a positive number of seconds").decrypt().c_str());
            timeoutMs = static_cast<long long>(timeoutSec * 1000.0);
        }
        lua_pop(luaState, 1);

        std::string gameId;
        lua_getglobal(luaState, envobfuscate("game").decrypt().c_str());
        if (lua_istable(luaState, -1))
        {
            lua_getfield(luaState, -1, envobfuscate("GameId").decrypt().c_str());
            if (lua_isstring(luaState, -1))
                gameId = lua_tostring(luaState, -1);
            lua_pop(luaState, 1);
        }
        lua_pop(luaState, 1);

        std::string placeId;
        lua_getglobal(luaState, envobfuscate("game").decrypt().c_str());
        if (lua_istable(luaState, -1))
        {
            lua_getfield(luaState, -1, envobfuscate("PlaceId").decrypt().c_str());
            if (lua_isstring(luaState, -1))
                placeId = lua_tostring(luaState, -1);
            lua_pop(luaState, 1);
        }
        lua_pop(luaState, 1);

        auto hwid = GetHardwareFingerprint();

        nlohmann::json sessionIdJson;
        sessionIdJson["GameId"] = gameId;
        sessionIdJson["PlaceId"] = placeId;

        headers.insert({ obfuscate("User-Agent").decrypt().c_str(),          obfuscate("AngolaExec/1.0.0").decrypt().c_str() });
        headers.insert({ obfuscate("Exploit-Identifier").decrypt().c_str(),  obfuscate("AngolaExec").decrypt().c_str() });
        headers.insert({ obfuscate("Roblox-Session-Id").decrypt().c_str(),   sessionIdJson.dump() });
        headers.insert({ obfuscate("AngolaExec-Fingerprint").decrypt().c_str(), hwid.value_or(obfuscate("Unknown").decrypt().c_str()) });

        return Yielding::YieldExecution(luaState, [=]() -> std::function<int(lua_State*)>
            {
                cpr::Response response;
                cpr::Timeout timeout{ std::chrono::milliseconds{ timeoutMs } };
                try
                {
                    switch (method)
                    {
                    case H_GET:     response = cpr::Get(cpr::Url{ url }, timeout, cookies, headers, cpr::VerifySsl{ false }); break;
                    case H_HEAD:    response = cpr::Head(cpr::Url{ url }, timeout, cookies, headers, cpr::VerifySsl{ false }); break;
                    case H_POST:    response = cpr::Post(cpr::Url{ url }, cpr::Body{ body }, timeout, cookies, headers, cpr::VerifySsl{ false }); break;
                    case H_PUT:     response = cpr::Put(cpr::Url{ url }, cpr::Body{ body }, timeout, cookies, headers, cpr::VerifySsl{ false }); break;
                    case H_DELETE:  response = cpr::Delete(cpr::Url{ url }, cpr::Body{ body }, timeout, cookies, headers, cpr::VerifySsl{ false }); break;
                    case H_OPTIONS: response = cpr::Options(cpr::Url{ url }, cpr::Body{ body }, timeout, cookies, headers, cpr::VerifySsl{ false }); break;
                    default: throw std::runtime_error(obfuscate("Invalid request method").decrypt().c_str());
                    }
                }
                catch (const std::exception& ex)
                {
                    std::string err = obfuscate("Request failed: ").decrypt().c_str();
                    err += ex.what();
                    return [err](lua_State* L) -> int
                        {
                            lua_newtable(L);

                            lua_pushboolean(L, false);
                            lua_setfield(L, -2, envobfuscate("Success").decrypt().c_str());

                            lua_pushinteger(L, 0);
                            lua_setfield(L, -2, envobfuscate("StatusCode").decrypt().c_str());

                            lua_pushstring(L, err.c_str());
                            lua_setfield(L, -2, envobfuscate("StatusMessage").decrypt().c_str());

                            lua_newtable(L);
                            lua_setfield(L, -2, envobfuscate("Headers").decrypt().c_str());

                            lua_newtable(L);
                            lua_setfield(L, -2, envobfuscate("Cookies").decrypt().c_str());

                            lua_pushstring(L, err.c_str());
                            lua_setfield(L, -2, envobfuscate("Body").decrypt().c_str());

                            return 1;
                        };
                }

                return [response](lua_State* L) -> int
                    {
                        if (response.error.code != cpr::ErrorCode::OK)
                        {
                            std::string err = obfuscate("Request failed: ").decrypt().c_str();
                            err += response.error.message;

                            lua_newtable(L);

                            lua_pushboolean(L, false);
                            lua_setfield(L, -2, envobfuscate("Success").decrypt().c_str());

                            lua_pushinteger(L, response.status_code);
                            lua_setfield(L, -2, envobfuscate("StatusCode").decrypt().c_str());

                            lua_pushstring(L, err.c_str());
                            lua_setfield(L, -2, envobfuscate("StatusMessage").decrypt().c_str());

                            lua_newtable(L);
                            lua_setfield(L, -2, envobfuscate("Headers").decrypt().c_str());

                            lua_newtable(L);
                            lua_setfield(L, -2, envobfuscate("Cookies").decrypt().c_str());

                            lua_pushstring(L, err.c_str());
                            lua_setfield(L, -2, envobfuscate("Body").decrypt().c_str());

                            return 1;
                        }

                        lua_newtable(L);
                        lua_pushboolean(L, response.status_code >= 200 && response.status_code < 300);
                        lua_setfield(L, -2, envobfuscate("Success").decrypt().c_str());

                        lua_pushinteger(L, response.status_code);
                        lua_setfield(L, -2, envobfuscate("StatusCode").decrypt().c_str());

                        std::string phrase;
                        switch (response.status_code)
                        {
                        case 100: phrase = obfuscate("Continue").decrypt().c_str(); break;
                        case 101: phrase = obfuscate("Switching Protocols").decrypt().c_str(); break;
                        case 102: phrase = obfuscate("Processing").decrypt().c_str(); break;
                        case 103: phrase = obfuscate("Early Hints").decrypt().c_str(); break;

                        case 200: phrase = obfuscate("OK").decrypt().c_str(); break;
                        case 201: phrase = obfuscate("Created").decrypt().c_str(); break;
                        case 202: phrase = obfuscate("Accepted").decrypt().c_str(); break;
                        case 203: phrase = obfuscate("Non-Authoritative Information").decrypt().c_str(); break;
                        case 204: phrase = obfuscate("No Content").decrypt().c_str(); break;
                        case 205: phrase = obfuscate("Reset Content").decrypt().c_str(); break;
                        case 206: phrase = obfuscate("Partial Content").decrypt().c_str(); break;
                        case 207: phrase = obfuscate("Multi-Status").decrypt().c_str(); break;
                        case 208: phrase = obfuscate("Already Reported").decrypt().c_str(); break;
                        case 226: phrase = obfuscate("IM Used").decrypt().c_str(); break;

                        case 300: phrase = obfuscate("Multiple Choices").decrypt().c_str(); break;
                        case 301: phrase = obfuscate("Moved Permanently").decrypt().c_str(); break;
                        case 302: phrase = obfuscate("Found").decrypt().c_str(); break;
                        case 303: phrase = obfuscate("See Other").decrypt().c_str(); break;
                        case 304: phrase = obfuscate("Not Modified").decrypt().c_str(); break;
                        case 305: phrase = obfuscate("Use Proxy").decrypt().c_str(); break;
                        case 307: phrase = obfuscate("Temporary Redirect").decrypt().c_str(); break;
                        case 308: phrase = obfuscate("Permanent Redirect").decrypt().c_str(); break;

                        case 400: phrase = obfuscate("Bad Request").decrypt().c_str(); break;
                        case 401: phrase = obfuscate("Unauthorized").decrypt().c_str(); break;
                        case 402: phrase = obfuscate("Payment Required").decrypt().c_str(); break;
                        case 403: phrase = obfuscate("Forbidden").decrypt().c_str(); break;
                        case 404: phrase = obfuscate("Not Found").decrypt().c_str(); break;
                        case 405: phrase = obfuscate("Method Not Allowed").decrypt().c_str(); break;
                        case 406: phrase = obfuscate("Not Acceptable").decrypt().c_str(); break;
                        case 407: phrase = obfuscate("Proxy Authentication Required").decrypt().c_str(); break;
                        case 408: phrase = obfuscate("Request Timeout").decrypt().c_str(); break;
                        case 409: phrase = obfuscate("Conflict").decrypt().c_str(); break;
                        case 410: phrase = obfuscate("Gone").decrypt().c_str(); break;
                        case 411: phrase = obfuscate("Length Required").decrypt().c_str(); break;
                        case 412: phrase = obfuscate("Precondition Failed").decrypt().c_str(); break;
                        case 413: phrase = obfuscate("Payload Too Large").decrypt().c_str(); break;
                        case 414: phrase = obfuscate("URI Too Long").decrypt().c_str(); break;
                        case 415: phrase = obfuscate("Unsupported Media Type").decrypt().c_str(); break;
                        case 416: phrase = obfuscate("Range Not Satisfiable").decrypt().c_str(); break;
                        case 417: phrase = obfuscate("Expectation Failed").decrypt().c_str(); break;
                        case 418: phrase = obfuscate("I'm a teapot").decrypt().c_str(); break;
                        case 422: phrase = obfuscate("Unprocessable Entity").decrypt().c_str(); break;
                        case 423: phrase = obfuscate("Locked").decrypt().c_str(); break;
                        case 424: phrase = obfuscate("Failed Dependency").decrypt().c_str(); break;
                        case 426: phrase = obfuscate("Upgrade Required").decrypt().c_str(); break;
                        case 428: phrase = obfuscate("Precondition Required").decrypt().c_str(); break;
                        case 429: phrase = obfuscate("Too Many Requests").decrypt().c_str(); break;
                        case 431: phrase = obfuscate("Request Header Fields Too Large").decrypt().c_str(); break;
                        case 451: phrase = obfuscate("Unavailable For Legal Reasons").decrypt().c_str(); break;

                        case 500: phrase = obfuscate("Internal Server Error").decrypt().c_str(); break;
                        case 501: phrase = obfuscate("Not Implemented").decrypt().c_str(); break;
                        case 502: phrase = obfuscate("Bad Gateway").decrypt().c_str(); break;
                        case 503: phrase = obfuscate("Service Unavailable").decrypt().c_str(); break;
                        case 504: phrase = obfuscate("Gateway Time-out").decrypt().c_str(); break;
                        case 505: phrase = obfuscate("HTTP Version Not Supported").decrypt().c_str(); break;
                        case 506: phrase = obfuscate("Variant Also Negotiates").decrypt().c_str(); break;
                        case 507: phrase = obfuscate("Insufficient Storage").decrypt().c_str(); break;
                        case 508: phrase = obfuscate("Loop Detected").decrypt().c_str(); break;
                        case 510: phrase = obfuscate("Not Extended").decrypt().c_str(); break;
                        case 511: phrase = obfuscate("Network Authentication Required").decrypt().c_str(); break;

                        default: phrase.clear(); break;
                        }
                        lua_pushstring(L, phrase.c_str());
                        lua_setfield(L, -2, envobfuscate("StatusMessage").decrypt().c_str());

                        lua_newtable(L);
                        for (const auto& header : response.header)
                        {
                            lua_pushstring(L, header.first.c_str());
                            lua_pushstring(L, header.second.c_str());
                            lua_settable(L, -3);
                        }
                        lua_setfield(L, -2, envobfuscate("Headers").decrypt().c_str());

                        lua_newtable(L);
                        for (const auto& c : response.cookies.map_)
                        {
                            lua_pushstring(L, c.first.c_str());
                            lua_pushstring(L, c.second.c_str());
                            lua_settable(L, -3);
                        }
                        lua_setfield(L, -2, envobfuscate("Cookies").decrypt().c_str());

                        lua_pushlstring(L, response.text.data(), response.text.size());
                        lua_setfield(L, -2, envobfuscate("Body").decrypt().c_str());

                        return 1;
                    };
            });
    }

    inline void Load(lua_State* luaState)
    {
        globals::RegisterGlobal(luaState, envobfuscate("HttpGet").decrypt().c_str(), Http::HttpGet);
        globals::RegisterGlobal(luaState, envobfuscate("request").decrypt().c_str(), Http::request);
        globals::RegisterGlobal(luaState, envobfuscate("http_request").decrypt().c_str(), Http::request);

        lua_newtable(luaState);
        globals::RegisterField(luaState, envobfuscate("request").decrypt().c_str(), Http::request);
        lua_setglobal(luaState, envobfuscate("http").decrypt().c_str());
    }
}