// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define WIDL_C_INLINE_WRAPPERS
#include <windows.h>
#include <initguid.h>
#include <d3d12.h>
#include <dxgi1_4.h>

static void fail(const char *what, HRESULT hr) {
    char message[512];
    DWORD n;
    int len = wsprintfA(message, "%s failed: %08lx\n", what, hr);
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), message, len, &n, NULL);
    ExitProcess(20);
}
#define CHECK(call) do { HRESULT hr = (call); if (hr != S_OK) fail(#call, hr); } while (0)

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
    for (int i = 0; i < 1200; ++i) {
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
                                  0, 0, 320, 240, NULL, NULL, wc.hInstance, NULL);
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
    DXGI_SWAP_CHAIN_DESC1 desc = {.Width = 320, .Height = 240, .Format = DXGI_FORMAT_R8G8B8A8_UNORM,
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
    const D3D12_RECT patch[] = {{40,60,120,180}, {200,60,280,180}};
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
        barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
        ID3D12GraphicsCommandList_ResourceBarrier(list, 1, &barrier);
        CHECK(ID3D12GraphicsCommandList_Close(list));
        ID3D12CommandList *commands[] = {(ID3D12CommandList *)list};
        ID3D12CommandQueue_ExecuteCommandLists(queue, 1, commands);
        CHECK(IDXGISwapChain3_Present(chain, 1, 0));
        CHECK(ID3D12CommandQueue_Signal(queue, fence, i + 1));
        CHECK(ID3D12Fence_SetEventOnCompletion(fence, i + 1, done));
        if (WaitForSingleObject(done, 60000) != WAIT_OBJECT_0 ||
            ID3D12Fence_GetCompletedValue(fence) != i + 1) ExitProcess(14);
        CHECK(ID3D12Device_GetDeviceRemovedReason(dev));
        ID3D12Resource_Release(back);
        if (!i) capture(L"C:\\first", L"C:\\seen");
        else capture(L"C:\\second", L"C:\\checked");
    }
    CHECK(ID3D12Device_GetDeviceRemovedReason(dev));
    CloseHandle(done);
    IDXGISwapChain3_Release(chain);
    IDXGIFactory2_Release(factory);
    ID3D12GraphicsCommandList_Release(list);
    ID3D12CommandAllocator_Release(alloc);
    ID3D12DescriptorHeap_Release(heap);
    ID3D12Fence_Release(fence);
    ID3D12CommandQueue_Release(queue);
    ID3D12Device_Release(dev);
    DestroyWindow(window);
    ExitProcess(0);
}
