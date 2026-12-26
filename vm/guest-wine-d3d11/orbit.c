// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include "shaders.h"

static void mark(const char *message) {
    DWORD n;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), message, lstrlenA(message), &n, NULL);
}

#define CHECK(expr) do { if ((expr) != S_OK) { mark(#expr " failed\n"); ExitProcess(20); } } while (0)

static void pump(void) {
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

#ifdef FRICO_PROTON
#define CHALLENGE L"C:\\challenge"
#define GFX L"C:\\"
#else
#define CHALLENGE L"Z:\\challenge"
#define GFX L"Z:\\run\\gfx\\"
#endif

static void capture(const WCHAR *painted, const WCHAR *captured) {
    HANDLE ready = CreateFileW(painted, GENERIC_WRITE, 0, NULL,
                               CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (ready == INVALID_HANDLE_VALUE) ExitProcess(14);
    CloseHandle(ready);
    for (int tick = 0; tick < 1800; ++tick) {
        pump();
        if (GetFileAttributesW(captured) != INVALID_FILE_ATTRIBUTES) return;
        Sleep(50);
    }
    ExitProcess(15);
}

void WINAPI desktop_entry(void) {
    BYTE rgb[3];
    DWORD count;
    HANDLE input = CreateFileW(CHALLENGE, GENERIC_READ, 0, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (!ReadFile(input, rgb, sizeof rgb, &count, NULL) || count != sizeof rgb)
        ExitProcess(10);
    CloseHandle(input);
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"FricoOrbit";
    if (!RegisterClassW(&wc)) ExitProcess(11);
    HWND window = CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName, L"Frico Orbit",
                                  WS_POPUP | WS_VISIBLE, 0, 0, 320, 240,
                                  NULL, NULL, wc.hInstance, NULL);
    if (!window) ExitProcess(12);
    pump();
    DXGI_SWAP_CHAIN_DESC swap = {0};
    swap.BufferDesc.Width = 320;
    swap.BufferDesc.Height = 240;
    swap.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    swap.SampleDesc.Count = 1;
    swap.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    swap.BufferCount = 2;
    swap.OutputWindow = window;
    swap.Windowed = TRUE;
    swap.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    D3D_FEATURE_LEVEL requested = D3D_FEATURE_LEVEL_11_0, actual;
    ID3D11Device *dev;
    ID3D11DeviceContext *ctx;
    IDXGISwapChain *chain;
    CHECK(D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0,
          &requested, 1, D3D11_SDK_VERSION, &swap, &chain, &dev, &actual, &ctx));
    if (actual != requested) ExitProcess(13);
    ID3D11Texture2D *image;
    ID3D11RenderTargetView *view;
    CHECK(IDXGISwapChain_GetBuffer(chain, 0, &IID_ID3D11Texture2D, (void **)&image));
    CHECK(ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)image, NULL, &view));
    ID3D11Texture2D_Release(image);
    ID3D11VertexShader *vs;
    ID3D11PixelShader *ps;
    CHECK(ID3D11Device_CreateVertexShader(dev, vertex, sizeof vertex, NULL, &vs));
    CHECK(ID3D11Device_CreatePixelShader(dev, pixel, sizeof pixel, NULL, &ps));
    ID3D11Buffer *palette;
    D3D11_BUFFER_DESC desc = {0};
    desc.ByteWidth = 16;
    desc.Usage = D3D11_USAGE_DEFAULT;
    desc.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
    CHECK(ID3D11Device_CreateBuffer(dev, &desc, NULL, &palette));
    ID3D11DeviceContext_VSSetShader(ctx, vs, NULL, 0);
    ID3D11DeviceContext_PSSetShader(ctx, ps, NULL, 0);
    ID3D11DeviceContext_PSSetConstantBuffers(ctx, 0, 1, &palette);
    ID3D11DeviceContext_IASetPrimitiveTopology(ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    D3D11_VIEWPORT viewport = {0, 0, 320, 240, 0, 1};
    ID3D11DeviceContext_RSSetViewports(ctx, 1, &viewport);
    for (int frame = 0; frame < 4; ++frame) {
        pump();
        // The first presentation must never pass as the final capture.
        float color[4] = {rgb[0]/255.f, rgb[1]/255.f, rgb[2]/255.f, 1.f};
        if (!frame) color[0] = color[1] = color[2] = 0.f;
        ID3D11DeviceContext_UpdateSubresource(ctx, (ID3D11Resource *)palette, 0, NULL, color, 0, 0);
        ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &view, NULL);
        ID3D11DeviceContext_Draw(ctx, 3, 0);
        CHECK(IDXGISwapChain_Present(chain, 1, 0));
        CHECK(ID3D11Device_GetDeviceRemovedReason(dev));
#ifdef FRICO_PROTON
        if (!frame) capture(GFX L"first", GFX L"seen");
#endif
    }
    mark("D3D11: presented\n");
    capture(GFX L"painted", GFX L"captured");
    ID3D11DeviceContext_ClearState(ctx);
    ID3D11DeviceContext_Flush(ctx);
    CHECK(ID3D11Device_GetDeviceRemovedReason(dev));
    ID3D11Buffer_Release(palette);
    ID3D11PixelShader_Release(ps);
    ID3D11VertexShader_Release(vs);
    ID3D11RenderTargetView_Release(view);
    IDXGISwapChain_Release(chain);
    ID3D11DeviceContext_Release(ctx);
    ID3D11Device_Release(dev);
    DestroyWindow(window);
    ExitProcess(0);
}
