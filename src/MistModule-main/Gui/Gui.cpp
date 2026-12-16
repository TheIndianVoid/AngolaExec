#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <d3d11.h>
#include <tchar.h>
#include <commdlg.h>
#include <shellapi.h>

#include <algorithm>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "imgui.h"
#include "backends/imgui_impl_dx11.h"
#include "backends/imgui_impl_win32.h"
#include "addons/TextEditor.h"

#include "../module/src/Common/Paths.hpp"

#pragma comment(lib, "d3d11.lib")

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace
{
    ID3D11Device* g_device = nullptr;
    ID3D11DeviceContext* g_context = nullptr;
    IDXGISwapChain* g_swapChain = nullptr;
    ID3D11RenderTargetView* g_renderTarget = nullptr;
    bool g_resizePending = false;
    UINT g_resizeWidth = 0;
    UINT g_resizeHeight = 0;

    void CreateRenderTarget()
    {
        ID3D11Texture2D* backBuffer = nullptr;
        if (SUCCEEDED(g_swapChain->GetBuffer(0, IID_PPV_ARGS(&backBuffer))) && backBuffer)
        {
            g_device->CreateRenderTargetView(backBuffer, nullptr, &g_renderTarget);
            backBuffer->Release();
        }
    }

    void ReleaseRenderTarget()
    {
        if (g_renderTarget)
        {
            g_renderTarget->Release();
            g_renderTarget = nullptr;
        }
    }

    bool CreateDeviceD3D(HWND window)
    {
        DXGI_SWAP_CHAIN_DESC desc{};
        desc.BufferCount = 2;
        desc.BufferDesc.Width = 0;
        desc.BufferDesc.Height = 0;
        desc.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        desc.BufferDesc.RefreshRate.Numerator = 60;
        desc.BufferDesc.RefreshRate.Denominator = 1;
        desc.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
        desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        desc.OutputWindow = window;
        desc.SampleDesc.Count = 1;
        desc.SampleDesc.Quality = 0;
        desc.Windowed = TRUE;
        desc.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

        const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
        D3D_FEATURE_LEVEL obtained{};

        HRESULT hr = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
            levels, 2, D3D11_SDK_VERSION,
            &desc, &g_swapChain, &g_device, &obtained, &g_context);

        if (hr == DXGI_ERROR_UNSUPPORTED)
            hr = D3D11CreateDeviceAndSwapChain(
                nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0,
                levels, 2, D3D11_SDK_VERSION,
                &desc, &g_swapChain, &g_device, &obtained, &g_context);

        if (FAILED(hr))
            return false;

        CreateRenderTarget();
        return true;
    }

    void CleanupDeviceD3D()
    {
        ReleaseRenderTarget();
        if (g_swapChain) { g_swapChain->Release(); g_swapChain = nullptr; }
        if (g_context) { g_context->Release(); g_context = nullptr; }
        if (g_device) { g_device->Release(); g_device = nullptr; }
    }

    LRESULT WINAPI WndProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
    {
        if (ImGui_ImplWin32_WndProcHandler(window, message, wParam, lParam))
            return true;

        switch (message)
        {
        case WM_SIZE:
            if (wParam != SIZE_MINIMIZED)
            {
                g_resizePending = true;
                g_resizeWidth = LOWORD(lParam);
                g_resizeHeight = HIWORD(lParam);
            }
            return 0;

        case WM_SYSCOMMAND:
            if ((wParam & 0xfff0) == SC_KEYMENU)
                return 0;
            break;

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        }

        return DefWindowProcW(window, message, wParam, lParam);
    }

    std::string Narrow(const std::wstring& text)
    {
        if (text.empty())
            return {};

        const int size = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
        std::string result(size, '\0');
        WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), result.data(), size, nullptr, nullptr);
        return result;
    }

    class Client
    {
    public:
        Client()
        {
            Paths::EnsureDirectories();

            editor_.SetLanguageDefinition(TextEditor::LanguageDefinition::Lua());
            editor_.SetPalette(TextEditor::GetDarkPalette());
            editor_.SetTabSize(4);
            editor_.SetShowWhitespaces(false);
            editor_.SetText("print(\"hello from mist\")\n");

            status_ = "ready - " + Narrow(Paths::Root().wstring());
        }

        void Draw()
        {
            const ImGuiViewport* viewport = ImGui::GetMainViewport();
            ImGui::SetNextWindowPos(viewport->WorkPos);
            ImGui::SetNextWindowSize(viewport->WorkSize);

            constexpr ImGuiWindowFlags flags =
                ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
                ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_MenuBar;

            if (ImGui::Begin("##mist", nullptr, flags))
            {
                DrawMenuBar();
                DrawToolbar();

                ImGui::Separator();

                const float logHeight = showLog_ ? 200.0f : 0.0f;
                const float editorHeight = ImGui::GetContentRegionAvail().y - logHeight - ImGui::GetTextLineHeightWithSpacing() - 8.0f;

                editor_.Render("##editor", ImVec2(0.0f, std::max(editorHeight, 80.0f)), true);

                if (showLog_)
                    DrawLog();

                DrawStatusBar();
            }
            ImGui::End();

            if (ImGui::IsKeyPressed(ImGuiKey_F5, false) ||
                (ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_Enter, false)))
                Execute();
        }

    private:
        void DrawMenuBar()
        {
            if (!ImGui::BeginMenuBar())
                return;

            if (ImGui::BeginMenu("File"))
            {
                if (ImGui::MenuItem("Open...", "Ctrl+O"))
                    Open();
                if (ImGui::MenuItem("Save As...", "Ctrl+S"))
                    SaveAs();
                ImGui::Separator();
                if (ImGui::MenuItem("Open mist folder"))
                    ShellOpenRoot();
                ImGui::Separator();
                if (ImGui::MenuItem("Exit"))
                    PostQuitMessage(0);
                ImGui::EndMenu();
            }

            if (ImGui::BeginMenu("View"))
            {
                ImGui::MenuItem("Log", nullptr, &showLog_);
                ImGui::EndMenu();
            }

            ImGui::EndMenuBar();
        }

        void DrawToolbar()
        {
            if (ImGui::Button("Execute (F5)"))
                Execute();

            ImGui::SameLine();
            if (ImGui::Button("Clear"))
                editor_.SetText("");

            ImGui::SameLine();
            if (ImGui::Button("Open"))
                Open();

            ImGui::SameLine();
            if (ImGui::Button("Save As"))
                SaveAs();

            ImGui::SameLine();
            ImGui::TextDisabled("|");

            ImGui::SameLine();
            const auto position = editor_.GetCursorPosition();
            ImGui::Text("Ln %d, Col %d", position.mLine + 1, position.mColumn + 1);
        }

        void DrawLog()
        {
            RefreshLog();

            if (ImGui::BeginChild("##log", ImVec2(0.0f, 190.0f), true, ImGuiWindowFlags_HorizontalScrollbar))
            {
                for (const auto& line : logLines_)
                {
                    ImVec4 colour(0.78f, 0.78f, 0.78f, 1.0f);
                    if (line.find("[FATAL]") != std::string::npos) colour = ImVec4(1.00f, 0.35f, 0.35f, 1.0f);
                    else if (line.find("[ERROR]") != std::string::npos) colour = ImVec4(1.00f, 0.45f, 0.40f, 1.0f);
                    else if (line.find("[WARN ]") != std::string::npos) colour = ImVec4(1.00f, 0.80f, 0.35f, 1.0f);
                    else if (line.find("[INFO ]") != std::string::npos) colour = ImVec4(0.55f, 0.80f, 1.00f, 1.0f);

                    ImGui::TextColored(colour, "%s", line.c_str());
                }

                if (logGrew_)
                    ImGui::SetScrollHereY(1.0f);
            }
            ImGui::EndChild();
        }

        void DrawStatusBar()
        {
            ImGui::Separator();
            ImGui::TextUnformatted(status_.c_str());
        }

        void Execute()
        {
            const std::string source = editor_.GetText();
            if (source.empty())
            {
                status_ = "nothing to execute";
                return;
            }

            std::error_code ec;
            std::filesystem::create_directories(Paths::Bin(), ec);

            {
                std::ofstream file(Paths::ExecScript(), std::ios::binary | std::ios::trunc);
                if (!file.is_open())
                {
                    status_ = "failed to write " + Narrow(Paths::ExecScript().wstring());
                    return;
                }
                file.write(source.data(), static_cast<std::streamsize>(source.size()));
            }

            std::ofstream flag(Paths::ExecFlag(), std::ios::binary | std::ios::trunc);
            if (!flag.is_open())
            {
                status_ = "failed to raise execute flag";
                return;
            }
            flag.put('1');

            status_ = "sent " + std::to_string(source.size()) + " bytes to the executor";
        }

        void Open()
        {
            wchar_t path[MAX_PATH]{};

            OPENFILENAMEW dialog{};
            dialog.lStructSize = sizeof(dialog);
            dialog.hwndOwner = GetActiveWindow();
            dialog.lpstrFilter = L"Luau scripts\0*.lua;*.luau;*.txt\0All files\0*.*\0";
            dialog.lpstrFile = path;
            dialog.nMaxFile = MAX_PATH;
            dialog.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

            if (!GetOpenFileNameW(&dialog))
                return;

            std::ifstream file(path, std::ios::binary);
            if (!file.is_open())
            {
                status_ = "could not open the selected file";
                return;
            }

            std::ostringstream buffer;
            buffer << file.rdbuf();
            editor_.SetText(buffer.str());

            status_ = "opened " + Narrow(path);
        }

        void SaveAs()
        {
            wchar_t path[MAX_PATH] = L"script.lua";

            OPENFILENAMEW dialog{};
            dialog.lStructSize = sizeof(dialog);
            dialog.hwndOwner = GetActiveWindow();
            dialog.lpstrFilter = L"Luau scripts\0*.lua;*.luau;*.txt\0All files\0*.*\0";
            dialog.lpstrFile = path;
            dialog.nMaxFile = MAX_PATH;
            dialog.lpstrDefExt = L"lua";
            dialog.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

            if (!GetSaveFileNameW(&dialog))
                return;

            std::ofstream file(path, std::ios::binary | std::ios::trunc);
            if (!file.is_open())
            {
                status_ = "could not save to the selected path";
                return;
            }

            const std::string source = editor_.GetText();
            file.write(source.data(), static_cast<std::streamsize>(source.size()));

            status_ = "saved " + Narrow(path);
        }

        void ShellOpenRoot()
        {
            ShellExecuteW(nullptr, L"open", Paths::Root().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }

        void RefreshLog()
        {
            const auto now = GetTickCount64();
            if (now - lastLogPoll_ < 250)
            {
                logGrew_ = false;
                return;
            }
            lastLogPoll_ = now;

            std::error_code ec;
            const auto size = std::filesystem::file_size(Paths::LogFile(), ec);
            if (ec)
            {
                logGrew_ = false;
                return;
            }

            if (size == lastLogSize_)
            {
                logGrew_ = false;
                return;
            }

            logGrew_ = size > lastLogSize_;
            lastLogSize_ = size;

            std::ifstream file(Paths::LogFile(), std::ios::binary);
            if (!file.is_open())
                return;

            constexpr std::uintmax_t tail = 128 * 1024;
            if (size > tail)
                file.seekg(static_cast<std::streamoff>(size - tail), std::ios::beg);

            logLines_.clear();
            std::string line;
            while (std::getline(file, line))
            {
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                logLines_.push_back(line);
            }

            constexpr std::size_t maxLines = 2000;
            if (logLines_.size() > maxLines)
                logLines_.erase(logLines_.begin(), logLines_.end() - maxLines);
        }

        TextEditor editor_;
        std::string status_;
        std::vector<std::string> logLines_;
        std::uintmax_t lastLogSize_ = 0;
        std::uint64_t lastLogPoll_ = 0;
        bool logGrew_ = false;
        bool showLog_ = true;
    };
}

int APIENTRY wWinMain(HINSTANCE instance, HINSTANCE, LPWSTR, int)
{
    WNDCLASSEXW windowClass{};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.style = CS_CLASSDC;
    windowClass.lpfnWndProc = WndProc;
    windowClass.hInstance = instance;
    windowClass.hCursor = LoadCursor(nullptr, IDC_ARROW);
    windowClass.lpszClassName = L"MistGuiWindow";
    RegisterClassExW(&windowClass);

    HWND window = CreateWindowW(
        windowClass.lpszClassName, L"Mist",
        WS_OVERLAPPEDWINDOW,
        100, 100, 1000, 700,
        nullptr, nullptr, instance, nullptr);

    if (!CreateDeviceD3D(window))
    {
        CleanupDeviceD3D();
        UnregisterClassW(windowClass.lpszClassName, instance);
        return 1;
    }

    ShowWindow(window, SW_SHOWDEFAULT);
    UpdateWindow(window);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui::GetIO().ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    ImGui::StyleColorsDark();

    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 0.0f;
    style.FrameRounding = 3.0f;
    style.GrabRounding = 3.0f;
    style.ScrollbarRounding = 3.0f;
    style.WindowBorderSize = 0.0f;

    ImGui_ImplWin32_Init(window);
    ImGui_ImplDX11_Init(g_device, g_context);

    Client client;

    bool running = true;
    while (running)
    {
        MSG message;
        while (PeekMessage(&message, nullptr, 0, 0, PM_REMOVE))
        {
            TranslateMessage(&message);
            DispatchMessage(&message);
            if (message.message == WM_QUIT)
                running = false;
        }

        if (!running)
            break;

        if (g_resizePending)
        {
            ReleaseRenderTarget();
            g_swapChain->ResizeBuffers(0, g_resizeWidth, g_resizeHeight, DXGI_FORMAT_UNKNOWN, 0);
            g_resizePending = false;
            CreateRenderTarget();
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        client.Draw();

        ImGui::Render();

        constexpr float clear[4] = { 0.06f, 0.06f, 0.07f, 1.0f };
        g_context->OMSetRenderTargets(1, &g_renderTarget, nullptr);
        g_context->ClearRenderTargetView(g_renderTarget, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

        g_swapChain->Present(1, 0);
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();

    CleanupDeviceD3D();
    DestroyWindow(window);
    UnregisterClassW(windowClass.lpszClassName, instance);

    return 0;
}
