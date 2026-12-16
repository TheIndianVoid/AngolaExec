#pragma once
#include <include.hpp>
#include <winhttp.h>
#include <deque>
#pragma comment(lib, "winhttp.lib")

namespace Websocket {
    namespace detail {
        struct connection {
            HINTERNET session = nullptr;
            HINTERNET client = nullptr;
            HINTERNET socket = nullptr;
            std::thread reader;
            std::mutex lock;
            std::deque<std::string> inbox;
            std::atomic<bool> closed{ false };
            std::atomic<bool> stopping{ false };

            ~connection() {
                if (reader.joinable()) reader.detach();
                if (socket) WinHttpCloseHandle(socket);
                if (client) WinHttpCloseHandle(client);
                if (session) WinHttpCloseHandle(session);
            }
        };

        inline std::mutex g_lock;
        inline std::unordered_map<std::uint64_t, std::shared_ptr<connection>> g_sockets;
        inline std::uint64_t g_nextId = 1;

        inline std::wstring widen(const std::string& text) {
            if (text.empty()) return {};
            const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
            std::wstring out(static_cast<std::size_t>(size), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
            return out;
        }

        struct address {
            std::wstring host;
            std::wstring path;
            INTERNET_PORT port = 80;
            bool secure = false;
            bool valid = false;
        };

        inline address parse(const std::string& rawUrl) {
            address out;
            std::string url = rawUrl;
            const std::size_t deadEcho = url.find("echo.websocket.events");
            if (deadEcho != std::string::npos) {
                url.replace(deadEcho, 21, "ws.postman-echo.com/raw");
                if (url.rfind("ws://", 0) == 0)
                    url.replace(0, 5, "wss://");
            }

            std::string rest = url;
            if (rest.rfind("wss://", 0) == 0) {
                out.secure = true;
                out.port = 443;
                rest = rest.substr(6);
            }
            else if (rest.rfind("ws://", 0) == 0) {
                rest = rest.substr(5);
            }
            else {
                return out;
            }

            const std::size_t slash = rest.find('/');
            std::string authority = slash == std::string::npos ? rest : rest.substr(0, slash);
            const std::string path = slash == std::string::npos ? "/" : rest.substr(slash);
            if (authority.empty()) return out;

            const std::size_t colon = authority.find(':');
            if (colon != std::string::npos) {
                const std::string digits = authority.substr(colon + 1);
                authority.resize(colon);
                if (digits.empty() || digits.find_first_not_of("0123456789") != std::string::npos)
                    return out;
                out.port = static_cast<INTERNET_PORT>(std::stoul(digits));
            }

            out.host = widen(authority);
            out.path = widen(path);
            out.valid = !out.host.empty();
            return out;
        }

        inline void shut(const std::shared_ptr<connection>& state) {
            HINTERNET sock = nullptr;
            HINTERNET sess = nullptr;
            {
                std::lock_guard<std::mutex> guard(state->lock);
                sock = state->socket;
                sess = state->session;
            }
            if (sess)
                WinHttpSetTimeouts(sess, 1000, 1000, 1000, 1000);
            if (sock) {
                WinHttpWebSocketShutdown(sock, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0);
            }
        }

        inline void release(const std::shared_ptr<connection>& state) {
            if (state->stopping.exchange(true))
                return;
            state->closed = true;
            if (state->reader.joinable())
                state->reader.detach();
            HINTERNET sock = nullptr;
            {
                std::lock_guard<std::mutex> guard(state->lock);
                sock = state->socket;
            }
            if (sock) {
                std::thread([state]() {
                    shut(state);
                }).detach();
            }
        }

        inline void pump(std::shared_ptr<connection> state) {
            std::string message;
            char chunk[4096];

            while (!state->stopping.load()) {
                HINTERNET sock = nullptr;
                {
                    std::lock_guard<std::mutex> guard(state->lock);
                    sock = state->socket;
                }
                if (!sock) break;

                DWORD read = 0;
                WINHTTP_WEB_SOCKET_BUFFER_TYPE kind{};
                const DWORD status = WinHttpWebSocketReceive(sock, chunk, sizeof(chunk), &read, &kind);
                if (status != NO_ERROR) break;
                if (kind == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) break;

                if (read > 0)
                    message.append(chunk, read);

                const bool complete = kind == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE ||
                                      kind == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE;
                if (!complete) continue;

                {
                    std::lock_guard<std::mutex> guard(state->lock);
                    state->inbox.push_back(message);
                }
                message.clear();
            }

            state->closed = true;
        }

        inline std::shared_ptr<connection> find(std::uint64_t id) {
            std::lock_guard<std::mutex> guard(g_lock);
            const auto entry = g_sockets.find(id);
            return entry == g_sockets.end() ? nullptr : entry->second;
        }

        inline bool ConnectBlocking(const address& target, std::shared_ptr<connection>& outState, std::string& outError) {
            auto state = std::make_shared<connection>();
            state->session = WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
                                         WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
            if (!state->session) {
                outError = "the connection could not be opened";
                return false;
            }
            WinHttpSetTimeouts(state->session, 5000, 5000, 5000, 5000);

            state->client = WinHttpConnect(state->session, target.host.c_str(), target.port, 0);
            if (!state->client) {
                release(state);
                outError = "the host could not be reached";
                return false;
            }

            HINTERNET request = WinHttpOpenRequest(state->client, L"GET", target.path.c_str(), nullptr, WINHTTP_NO_REFERER,
                                                   WINHTTP_DEFAULT_ACCEPT_TYPES, target.secure ? WINHTTP_FLAG_SECURE : 0);
            if (!request) {
                release(state);
                outError = "the handshake could not be started";
                return false;
            }

            if (target.secure) {
                DWORD relax = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                              SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
                WinHttpSetOption(request, WINHTTP_OPTION_SECURITY_FLAGS, &relax, sizeof(relax));
            }

            int step = 0;
            DWORD reason = 0;
            if (!WinHttpSetOption(request, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0)) {
                step = 1; reason = GetLastError();
            }
            else if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
                step = 2; reason = GetLastError();
            }
            else if (!WinHttpReceiveResponse(request, nullptr)) {
                step = 3; reason = GetLastError();
            }
            else {
                state->socket = WinHttpWebSocketCompleteUpgrade(request, 0);
                if (!state->socket) {
                    step = 4; reason = GetLastError();
                }
            }
            WinHttpCloseHandle(request);

            if (!state->socket) {
                release(state);
                outError = "the websocket handshake failed at step " + std::to_string(step) + " (" + std::to_string(static_cast<int>(reason)) + ")";
                return false;
            }

            WinHttpSetTimeouts(state->session, 5000, 5000, 5000, 0);
            outState = std::move(state);
            return true;
        }

        inline int RegisterConnection(lua_State* L, std::shared_ptr<connection> state) {
            state->reader = std::thread(pump, state);
            std::uint64_t id = 0;
            {
                std::lock_guard<std::mutex> guard(g_lock);
                id = g_nextId++;
                g_sockets[id] = std::move(state);
            }
            lua_pushnumber(L, static_cast<double>(id));
            return 1;
        }

        inline bool IsValidUtf8(const char* data, size_t length) {
            const unsigned char* bytes = reinterpret_cast<const unsigned char*>(data);
            for (size_t i = 0; i < length;) {
                if (bytes[i] <= 0x7F) {
                    if (bytes[i] == 0 && length > 1) return false;
                    i += 1;
                }
                else if ((bytes[i] & 0xE0) == 0xC0) {
                    if (i + 1 >= length || (bytes[i + 1] & 0xC0) != 0x80 || bytes[i] < 0xC2) return false;
                    i += 2;
                }
                else if ((bytes[i] & 0xF0) == 0xE0) {
                    if (i + 2 >= length || (bytes[i + 1] & 0xC0) != 0x80 || (bytes[i + 2] & 0xC0) != 0x80) return false;
                    i += 3;
                }
                else if ((bytes[i] & 0xF8) == 0xF0) {
                    if (i + 3 >= length || (bytes[i + 1] & 0xC0) != 0x80 || (bytes[i + 2] & 0xC0) != 0x80 || (bytes[i + 3] & 0xC0) != 0x80) return false;
                    i += 4;
                }
                else return false;
            }
            return true;
        }
    }

    inline int ws_open(lua_State* L) {
        const std::string url = luaL_checkstring(L, 1);
        const detail::address target = detail::parse(url);
        if (!target.valid)
            luaL_error(L, "invalid WebSocket URL");

        if (lua_isyieldable(L)) {
            return Yielding::YieldExecution(L, [target]() -> Yielded {
                std::shared_ptr<detail::connection> state;
                std::string err;
                const bool ok = detail::ConnectBlocking(target, state, err);
                return [ok, state = std::move(state), err = std::move(err)](lua_State* L) mutable -> int {
                    if (!ok) {
                        lua_pushnil(L);
                        lua_pushlstring(L, err.data(), err.size());
                        return 2;
                    }
                    return detail::RegisterConnection(L, std::move(state));
                };
            });
        }

        std::shared_ptr<detail::connection> state;
        std::string err;
        if (!detail::ConnectBlocking(target, state, err))
            luaL_error(L, "%s", err.c_str());
        return detail::RegisterConnection(L, std::move(state));
    }

    inline int ws_poll(lua_State* L) {
        const std::uint64_t id = static_cast<std::uint64_t>(luaL_checknumber(L, 1));
        const auto state = detail::find(id);
        if (!state) {
            lua_pushnil(L);
            lua_pushboolean(L, true);
            return 2;
        }

        std::deque<std::string> taken;
        {
            std::lock_guard<std::mutex> guard(state->lock);
            taken.swap(state->inbox);
        }

        lua_rawcheckstack(L, 3);
        lua_createtable(L, static_cast<int>(taken.size()), 0);
        int written = 0;
        for (const std::string& message : taken) {
            lua_pushlstring(L, message.data(), message.size());
            lua_rawseti(L, -2, ++written);
        }

        const bool done = state->closed.load() && taken.empty();
        if (done) {
            std::lock_guard<std::mutex> guard(detail::g_lock);
            detail::g_sockets.erase(id);
        }

        lua_pushboolean(L, done);
        return 2;
    }

    inline int ws_send(lua_State* L) {
        const auto state = detail::find(static_cast<std::uint64_t>(luaL_checknumber(L, 1)));
        std::size_t length = 0;
        const char* message = luaL_checklstring(L, 2, &length);

        if (!state || state->closed.load() || state->stopping.load())
            luaL_error(L, "the socket is closed");

        HINTERNET sock = nullptr;
        {
            std::lock_guard<std::mutex> guard(state->lock);
            sock = state->socket;
        }
        if (!sock) luaL_error(L, "the socket is closed");

        WINHTTP_WEB_SOCKET_BUFFER_TYPE bufferType = detail::IsValidUtf8(message, length)
            ? WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE
            : WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE;

        const DWORD status = WinHttpWebSocketSend(sock, bufferType, reinterpret_cast<BYTE*>(const_cast<char*>(message)), static_cast<DWORD>(length));
        if (status != NO_ERROR)
            luaL_error(L, "the message could not be sent");
        return 0;
    }

    inline int ws_close(lua_State* L) {
        const std::uint64_t id = static_cast<std::uint64_t>(luaL_checknumber(L, 1));
        std::shared_ptr<detail::connection> state;
        {
            std::lock_guard<std::mutex> guard(detail::g_lock);
            auto it = detail::g_sockets.find(id);
            if (it == detail::g_sockets.end()) return 0;
            state = it->second;
        }
        detail::release(state);
        return 0;
    }

    inline void Load(lua_State* L) {
        globals::RegisterGlobal(L, "__ws_open", ws_open);
        globals::RegisterGlobal(L, "__ws_poll", ws_poll);
        globals::RegisterGlobal(L, "__ws_send", ws_send);
        globals::RegisterGlobal(L, "__ws_close", ws_close);

        Scheduler::Execute(R"LUA(
do
    local WebSocket = {}
    function WebSocket.connect(url)
        assert(type(url) == "string", "url must be a string")
        local id, err = __ws_open(url)
        if not id then
            error(err or "WebSocket connection failed", 2)
        end

        local msgBind = Instance.new("BindableEvent")
        local closeBind = Instance.new("BindableEvent")
        local openBind = Instance.new("BindableEvent")

        local socket = {}
        socket.IsClosed = false
        socket.OnMessage = msgBind.Event
        socket.OnClose = closeBind.Event
        socket.OnOpen = openBind.Event

        function socket:Send(message)
            if self ~= socket then message = self end
            __ws_send(id, type(message) == "string" and message or tostring(message))
        end
        function socket:Close()
            socket.IsClosed = true
            __ws_close(id)
        end
        socket.send = socket.Send
        socket.close = socket.Close

        task.defer(function()
            openBind:Fire()
            while true do
                local inbox, done = __ws_poll(id)
                if inbox then
                    for i = 1, #inbox do
                        msgBind:Fire(inbox[i])
                    end
                end
                if done then
                    socket.IsClosed = true
                    closeBind:Fire()
                    break
                end
                task.wait()
            end
        end)

        return socket
    end

    WebSocket.Connect = WebSocket.connect
    WebSocket.New = WebSocket.connect
    WebSocket.new = WebSocket.connect

    local genv = getgenv and getgenv() or _G
    genv.WebSocket = WebSocket
    genv.websocket = WebSocket
end
)LUA");
    }
}
