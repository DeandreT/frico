// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define WIDL_C_INLINE_WRAPPERS
#include <windows.h>
#include <initguid.h>
#include <d3d12.h>
#include <dxgi1_4.h>

#ifdef FRICO_INSTALLED_SEAT
enum { width = 800, height = 600, attempts = 3000 };
static const D3D12_RECT patch[] = {{100,150,300,450}, {500,150,700,450}};
#else
enum { width = 320, height = 240, attempts = 1200 };
static const D3D12_RECT patch[] = {{40,60,120,180}, {200,60,280,180}};
#endif

static void fail(const char *what, HRESULT hr) {
    char message[512];
    DWORD n;
    int len = wsprintfA(message, "%s failed: %08lx\n", what, hr);
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), message, len, &n, NULL);
    ExitProcess(20);
}
#define CHECK(call) do { HRESULT hr = (call); if (hr != S_OK) fail(#call, hr); } while (0)

#ifdef FRICO_INSTALLED_SEAT
// Resolve the device actually created above the swap chain. Never enumerate
// adapter zero as a substitute or export the LUID or full description.
static const char *selected_adapter(ID3D12Device *dev, IDXGIFactory2 *factory) {
    LUID id = ID3D12Device_GetAdapterLuid(dev);
    IDXGIFactory4 *lookup;
    IDXGIAdapter1 *adapter;
    DXGI_ADAPTER_DESC1 desc;
    if ((!id.HighPart && !id.LowPart) ||
        FAILED(IDXGIFactory2_QueryInterface(factory, &IID_IDXGIFactory4, (void **)&lookup)))
        return "unresolved";
    HRESULT hr = IDXGIFactory4_EnumAdapterByLuid(lookup, id, &IID_IDXGIAdapter1, (void **)&adapter);
    IDXGIFactory4_Release(lookup);
    if (FAILED(hr)) return "unresolved";
    hr = IDXGIAdapter1_GetDesc1(adapter, &desc);
    IDXGIAdapter1_Release(adapter);
    if (FAILED(hr) || id.HighPart != desc.AdapterLuid.HighPart ||
        id.LowPart != desc.AdapterLuid.LowPart) return "unresolved";
    const WCHAR *name = desc.Description;
    if (CompareStringOrdinal(name, 8, L"llvmpipe", 8, TRUE) == CSTR_EQUAL &&
        (!name[8] || name[8] == L' ')) return "llvmpipe";
    if (CompareStringOrdinal(name, 8, L"lavapipe", 8, TRUE) == CSTR_EQUAL &&
        (!name[8] || name[8] == L' ')) return "lavapipe";
    return "other";
}

static void read_run(char run[33]) {
    HANDLE file = CreateFileW(L"C:\\seat.run", GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING, 0, NULL);
    DWORD count;
    if (file == INVALID_HANDLE_VALUE) ExitProcess(24);
    BOOL ok = ReadFile(file, run, 33, &count, NULL);
    if (!CloseHandle(file) || !ok || count != 32) ExitProcess(24);
    run[32] = 0;
}

static void receipt(UINT phase, UINT completed, UINT wrong, const char *adapter, const char *run) {
    char report[128];
    DWORD written;
    int len = wsprintfA(report, "PRESENT fence=%u wrong=%u adapter=%s run=%s\n",
                        completed, wrong, adapter, run);
    HANDLE file = CreateFileW(phase ? L"C:\\second.present" : L"C:\\first.present",
                              GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) ExitProcess(25);
    BOOL ok = WriteFile(file, report, len, &written, NULL) && written == (DWORD)len &&
              FlushFileBuffers(file);
    if (!CloseHandle(file)) ExitProcess(27);
    if (!ok) ExitProcess(26);
}
#endif

static void pump(void) {
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void capture(const WCHAR *ready, const WCHAR *ack) {
    HANDLE file = CreateFileW(ready, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) ExitProcess(21);
    CloseHandle(file);
    for (int i = 0; i < attempts; ++i) {
        pump();
        if (GetFileAttributesW(ack) != INVALID_FILE_ATTRIBUTES) return;
        Sleep(50);
    }
    ExitProcess(22);
}

void WINAPI swap_entry(void) {
    // Imports resolve D3D12 and DXGI. Measure Core separately without drawing.
    if (GetEnvironmentVariableW(L"FRICO_LOAD_ONLY", NULL, 0))
        ExitProcess(LoadLibraryW(L"d3d12core.dll") ? 0 : 10);

    WNDCLASSW wc = {.lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL),
                    .lpszClassName = L"FricoSwap"};
    if (!RegisterClassW(&wc)) ExitProcess(11);
    HWND window = CreateWindowExW(0, wc.lpszClassName, L"FricoSwap", WS_POPUP | WS_VISIBLE,
                                  0, 0, width, height, NULL, NULL, wc.hInstance, NULL);
    if (!window) ExitProcess(12);
    pump();
    ID3D12Device *dev;
    ID3D12CommandQueue *queue;
    ID3D12CommandAllocator *alloc;
    ID3D12GraphicsCommandList *list;
    ID3D12Fence *fence;
    ID3D12DescriptorHeap *heap;
    D3D12_COMMAND_QUEUE_DESC q = {.Type = D3D12_COMMAND_LIST_TYPE_DIRECT};
    CHECK(D3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&dev));
    CHECK(ID3D12Device_CreateCommandQueue(dev, &q, &IID_ID3D12CommandQueue, (void **)&queue));
    CHECK(ID3D12Device_CreateCommandAllocator(dev, q.Type, &IID_ID3D12CommandAllocator, (void **)&alloc));
    CHECK(ID3D12Device_CreateCommandList(dev, 0, q.Type, alloc, NULL,
          &IID_ID3D12GraphicsCommandList, (void **)&list));
    CHECK(ID3D12Device_CreateFence(dev, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&fence));
    D3D12_DESCRIPTOR_HEAP_DESC h = {.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV, .NumDescriptors = 1};
    CHECK(ID3D12Device_CreateDescriptorHeap(dev, &h, &IID_ID3D12DescriptorHeap, (void **)&heap));
    D3D12_CPU_DESCRIPTOR_HANDLE rtv = ID3D12DescriptorHeap_GetCPUDescriptorHandleForHeapStart(heap);
    IDXGIFactory2 *factory;
    IDXGISwapChain1 *base;
    IDXGISwapChain3 *chain;
    DXGI_SWAP_CHAIN_DESC1 desc = {.Width = width, .Height = height, .Format = DXGI_FORMAT_R8G8B8A8_UNORM,
        .SampleDesc.Count = 1, .BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT,
        .BufferCount = 2, .SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD};
    CHECK(CreateDXGIFactory1(&IID_IDXGIFactory2, (void **)&factory));
    CHECK(IDXGIFactory2_CreateSwapChainForHwnd(factory, (IUnknown *)queue, window,
          &desc, NULL, NULL, &base));
    CHECK(IDXGISwapChain1_QueryInterface(base, &IID_IDXGISwapChain3, (void **)&chain));
    IDXGISwapChain1_Release(base);
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!done) ExitProcess(13);
    const float red[] = {1,0,0,1}, cyan[] = {0,1,1,1};
#ifdef FRICO_INSTALLED_SEAT
    char run[33];
    read_run(run);
    const char *adapter = selected_adapter(dev, factory);
    // Copy before flip-discard; examine only after the post-Present fence.
    enum { pitch = (width * 4 + 255) & ~255 };
    D3D12_HEAP_PROPERTIES hp = {.Type = D3D12_HEAP_TYPE_READBACK};
    D3D12_RESOURCE_DESC buf = {.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER,
        .Width = pitch * height, .Height = 1, .DepthOrArraySize = 1, .MipLevels = 1,
        .SampleDesc.Count = 1, .Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR};
    ID3D12Resource *copy;
    CHECK(ID3D12Device_CreateCommittedResource(dev, &hp, D3D12_HEAP_FLAG_NONE, &buf,
          D3D12_RESOURCE_STATE_COPY_DEST, NULL, &IID_ID3D12Resource, (void **)&copy));
    BOOL failed = FALSE;
#endif
    for (UINT i = 0; i < 2; ++i) {
        pump();
        if (i) {
            CHECK(ID3D12CommandAllocator_Reset(alloc));
            CHECK(ID3D12GraphicsCommandList_Reset(list, alloc, NULL));
        }
        ID3D12Resource *back;
        UINT index = IDXGISwapChain3_GetCurrentBackBufferIndex(chain);
        CHECK(IDXGISwapChain3_GetBuffer(chain, index, &IID_ID3D12Resource, (void **)&back));
        ID3D12Device_CreateRenderTargetView(dev, back, NULL, rtv);
        D3D12_RESOURCE_BARRIER barrier = {.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
            .Transition = {.pResource = back, .StateBefore = D3D12_RESOURCE_STATE_PRESENT,
                           .StateAfter = D3D12_RESOURCE_STATE_RENDER_TARGET}};
        ID3D12GraphicsCommandList_ResourceBarrier(list, 1, &barrier);
        ID3D12GraphicsCommandList_ClearRenderTargetView(list, rtv, red, 0, NULL);
        ID3D12GraphicsCommandList_ClearRenderTargetView(list, rtv, cyan, 1, &patch[i]);
        barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
#ifdef FRICO_INSTALLED_SEAT
        barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_SOURCE;
        ID3D12GraphicsCommandList_ResourceBarrier(list, 1, &barrier);
        D3D12_TEXTURE_COPY_LOCATION src = {.pResource = back, .Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX};
        D3D12_TEXTURE_COPY_LOCATION dst = {.pResource = copy, .Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT,
            .PlacedFootprint.Footprint = {DXGI_FORMAT_R8G8B8A8_UNORM, width, height, 1, pitch}};
        ID3D12GraphicsCommandList_CopyTextureRegion(list, &dst, 0, 0, 0, &src, NULL);
        barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
#endif
        barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
        ID3D12GraphicsCommandList_ResourceBarrier(list, 1, &barrier);
        CHECK(ID3D12GraphicsCommandList_Close(list));
        ID3D12CommandList *commands[] = {(ID3D12CommandList *)list};
        ID3D12CommandQueue_ExecuteCommandLists(queue, 1, commands);
        CHECK(IDXGISwapChain3_Present(chain, 1, 0));
        CHECK(ID3D12CommandQueue_Signal(queue, fence, i + 1));
        CHECK(ID3D12Fence_SetEventOnCompletion(fence, i + 1, done));
        if (WaitForSingleObject(done, 60000) != WAIT_OBJECT_0) ExitProcess(14);
        UINT64 completed = ID3D12Fence_GetCompletedValue(fence);
        if (completed != i + 1) ExitProcess(14);
        CHECK(ID3D12Device_GetDeviceRemovedReason(dev));
        ID3D12Resource_Release(back);
#ifdef FRICO_INSTALLED_SEAT
        BYTE *data;
        CHECK(ID3D12Resource_Map(copy, 0, NULL, (void **)&data));
        UINT wrong = 0;
        for (UINT y = 0; y < height; ++y) {
            for (UINT x = 0; x < width; ++x) {
                const BYTE *p = data + y * pitch + x * 4;
                BOOL inside = y >= 150 && y < 450 && x / 100 >= 1 + 4*i && x / 100 < 3 + 4*i;
                BYTE c = inside ? 255 : 0;
                wrong += p[0] != 255 - c || p[1] != c || p[2] != c || p[3] != 255;
            }
        }
        ID3D12Resource_Unmap(copy, 0, NULL);
        failed |= wrong != 0;
        receipt(i, (UINT)completed, wrong, adapter, run);
#endif
        if (!i) capture(L"C:\\first", L"C:\\seen");
        else capture(L"C:\\second", L"C:\\checked");
    }
    CHECK(ID3D12Device_GetDeviceRemovedReason(dev));
    CloseHandle(done);
#ifdef FRICO_INSTALLED_SEAT
    ID3D12Resource_Release(copy);
#endif
    IDXGISwapChain3_Release(chain);
    IDXGIFactory2_Release(factory);
    ID3D12GraphicsCommandList_Release(list);
    ID3D12CommandAllocator_Release(alloc);
    ID3D12DescriptorHeap_Release(heap);
    ID3D12Fence_Release(fence);
    ID3D12CommandQueue_Release(queue);
    ID3D12Device_Release(dev);
    DestroyWindow(window);
#ifdef FRICO_INSTALLED_SEAT
    if (failed) ExitProcess(23);
#endif
    ExitProcess(0);
}
