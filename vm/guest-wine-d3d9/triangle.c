// SPDX-License-Identifier: MIT
// Two overlapping, depth-tested triangles in clip space. No GDI paint path.
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <d3d9.h>

typedef struct { float x, y, z; DWORD color; } Vertex;
typedef IDirect3D9 *(WINAPI *Factory)(UINT);

static void mark(const char *message) {
    DWORD n;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), message, lstrlenA(message), &n, NULL);
}

#define CHECK(call) do { if ((call) != D3D_OK) { mark(#call " failed\n"); ExitProcess(20); } } while (0)

static void pump(void) {
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

void WINAPI desktop_entry(void) {
    BYTE colors[6];
    DWORD count;
    HANDLE input = CreateFileW(L"Z:\\challenge", GENERIC_READ, 0, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (!ReadFile(input, colors, sizeof colors, &count, NULL) || count != sizeof colors)
        ExitProcess(10);
    CloseHandle(input);
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Frico3D";
    if (!RegisterClassW(&wc)) ExitProcess(11);
    HWND window = CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName, L"Frico 3D",
                                  WS_POPUP | WS_VISIBLE, 0, 0, 320, 240,
                                  NULL, NULL, wc.hInstance, NULL);
    if (!window) ExitProcess(12);
    pump();
    mark("D3D9: loading\n");
    HMODULE dll = LoadLibraryW(L"d3d9.dll");
    if (!dll) {
        DWORD error = GetLastError();
        mark("D3D9: LoadLibraryW failed\n");
        ExitProcess(error ? error : 13);
    }
    Factory create = (Factory)(void *)GetProcAddress(dll, "Direct3DCreate9");
    if (!create) ExitProcess(14);
    mark("D3D9: factory\n");
    IDirect3D9 *api = create(D3D_SDK_VERSION);
    if (!api) ExitProcess(15);
    D3DPRESENT_PARAMETERS params = {0};
    params.BackBufferWidth = 320;
    params.BackBufferHeight = 240;
    params.BackBufferFormat = D3DFMT_X8R8G8B8;
    params.BackBufferCount = 1;
    params.SwapEffect = D3DSWAPEFFECT_DISCARD;
    params.hDeviceWindow = window;
    params.Windowed = TRUE;
    params.EnableAutoDepthStencil = TRUE;
    params.AutoDepthStencilFormat = D3DFMT_D16;
    params.PresentationInterval = D3DPRESENT_INTERVAL_ONE;
    IDirect3DDevice9 *dev = NULL;
    mark("D3D9: creating device\n");
    CHECK(IDirect3D9_CreateDevice(api, 0, D3DDEVTYPE_HAL, window,
                                 D3DCREATE_HARDWARE_VERTEXPROCESSING, &params, &dev));
    CHECK(IDirect3DDevice9_SetRenderState(dev, D3DRS_LIGHTING, FALSE));
    CHECK(IDirect3DDevice9_SetRenderState(dev, D3DRS_CULLMODE, D3DCULL_NONE));
    CHECK(IDirect3DDevice9_SetRenderState(dev, D3DRS_ZENABLE, D3DZB_TRUE));
    CHECK(IDirect3DDevice9_SetFVF(dev, D3DFVF_XYZ | D3DFVF_DIFFUSE));
    DWORD back = D3DCOLOR_XRGB(colors[3],colors[4],colors[5]);
    Vertex scene[] = {
        {0, .8f, .25f, D3DCOLOR_XRGB(255,colors[0],0)},
        {-.8f, -.8f, .25f, D3DCOLOR_XRGB(0,255,colors[1])},
        {.8f, -.8f, .25f, D3DCOLOR_XRGB(colors[2],0,255)},
        {0, -.9f, .75f, back}, {-.9f, .55f, .75f, back}, {.9f, .55f, .75f, back},
    };
    mark("D3D9: drawing\n");
    for (int frame = 0; frame < 4; ++frame) {
        pump();
        CHECK(IDirect3DDevice9_Clear(dev, 0, NULL, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER,
                                     D3DCOLOR_XRGB(12,18,32), 1.f, 0));
        CHECK(IDirect3DDevice9_BeginScene(dev));
        CHECK(IDirect3DDevice9_DrawPrimitiveUP(dev,D3DPT_TRIANGLELIST,2,scene,sizeof(Vertex)));
        CHECK(IDirect3DDevice9_EndScene(dev));
        CHECK(IDirect3DDevice9_Present(dev,NULL,NULL,NULL,NULL));
    }
    mark("D3D9: presented\n");
    HANDLE ready = CreateFileW(L"Z:\\run\\gfx\\painted", GENERIC_WRITE, 0, NULL,
                               CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (ready == INVALID_HANDLE_VALUE) ExitProcess(16);
    CloseHandle(ready);
    for (int tick = 0; tick < 1800; ++tick) {
        pump();
        if (GetFileAttributesW(L"Z:\\run\\gfx\\captured") != INVALID_FILE_ATTRIBUTES) {
            IDirect3DDevice9_Release(dev);
            IDirect3D9_Release(api);
            FreeLibrary(dll);
            DestroyWindow(window);
            ExitProcess(0);
        }
        Sleep(50);
    }
    ExitProcess(17);
}
