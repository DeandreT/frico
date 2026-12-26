// SPDX-License-Identifier: MIT
// Freestanding x64 guest client. Two 64x4 RGBA8 snapshots, no row padding.
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define WIDL_C_INLINE_WRAPPERS
#include <windows.h>
#include <initguid.h>
#include <d3d12.h>

static void fail(const char *what, HRESULT hr) {
    char message[512];
    DWORD n;
    int len = wsprintfA(message, "%s failed: %08lx\n", what, hr);
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), message, len, &n, NULL);
    ExitProcess(20);
}
#define CHECK(call) do { HRESULT hr = (call); if (hr != S_OK) fail(#call, hr); } while (0)

void WINAPI readback_entry(void) {
    ID3D12Device *dev;
    ID3D12CommandQueue *queue;
    ID3D12CommandAllocator *alloc;
    ID3D12GraphicsCommandList *list;
    ID3D12Fence *fence;
    ID3D12Resource *texture, *buffer;
    ID3D12DescriptorHeap *heap;
    D3D12_COMMAND_QUEUE_DESC q = {.Type = D3D12_COMMAND_LIST_TYPE_DIRECT};
    CHECK(D3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&dev));
    CHECK(ID3D12Device_CreateCommandQueue(dev, &q, &IID_ID3D12CommandQueue, (void **)&queue));
    CHECK(ID3D12Device_CreateCommandAllocator(dev, q.Type, &IID_ID3D12CommandAllocator, (void **)&alloc));
    CHECK(ID3D12Device_CreateCommandList(dev, 0, q.Type, alloc, NULL,
          &IID_ID3D12GraphicsCommandList, (void **)&list));
    CHECK(ID3D12Device_CreateFence(dev, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&fence));

    D3D12_HEAP_PROPERTIES props = {.Type = D3D12_HEAP_TYPE_DEFAULT,
        .CreationNodeMask = 1, .VisibleNodeMask = 1};
    D3D12_RESOURCE_DESC desc = {.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D,
        .Width = 64, .Height = 4, .DepthOrArraySize = 1, .MipLevels = 1,
        .Format = DXGI_FORMAT_R8G8B8A8_UNORM, .SampleDesc.Count = 1,
        .Flags = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET};
    CHECK(ID3D12Device_CreateCommittedResource(dev, &props, 0, &desc,
          D3D12_RESOURCE_STATE_RENDER_TARGET, NULL, &IID_ID3D12Resource, (void **)&texture));
    props.Type = D3D12_HEAP_TYPE_READBACK;
    desc = (D3D12_RESOURCE_DESC){.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER,
        .Width = 2048, .Height = 1, .DepthOrArraySize = 1, .MipLevels = 1,
        .SampleDesc.Count = 1, .Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR};
    CHECK(ID3D12Device_CreateCommittedResource(dev, &props, 0, &desc,
          D3D12_RESOURCE_STATE_COPY_DEST, NULL, &IID_ID3D12Resource, (void **)&buffer));
    D3D12_DESCRIPTOR_HEAP_DESC h = {.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV, .NumDescriptors = 1};
    CHECK(ID3D12Device_CreateDescriptorHeap(dev, &h, &IID_ID3D12DescriptorHeap, (void **)&heap));
    D3D12_CPU_DESCRIPTOR_HANDLE rtv = ID3D12DescriptorHeap_GetCPUDescriptorHandleForHeapStart(heap);
    ID3D12Device_CreateRenderTargetView(dev, texture, NULL, rtv);

    const float colors[2][4] = {{1,0,0,1}, {0,1,1,1}};
    const D3D12_RECT patch = {16,1,48,3};
    D3D12_TEXTURE_COPY_LOCATION src = {.pResource = texture, .Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX};
    D3D12_TEXTURE_COPY_LOCATION dst = {.pResource = buffer, .Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT,
        .PlacedFootprint.Footprint = {DXGI_FORMAT_R8G8B8A8_UNORM,64,4,1,256}};
    D3D12_RESOURCE_BARRIER barrier = {.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
        .Transition.pResource = texture};
    for (int i = 0; i < 2; ++i) {
        ID3D12GraphicsCommandList_ClearRenderTargetView(list, rtv, colors[i], i, i ? &patch : NULL);
        barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
        barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_SOURCE;
        ID3D12GraphicsCommandList_ResourceBarrier(list, 1, &barrier);
        dst.PlacedFootprint.Offset = i * 1024;
        ID3D12GraphicsCommandList_CopyTextureRegion(list, &dst, 0, 0, 0, &src, NULL);
        if (!i) {
            barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_SOURCE;
            barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_RENDER_TARGET;
            ID3D12GraphicsCommandList_ResourceBarrier(list, 1, &barrier);
        }
    }
    CHECK(ID3D12GraphicsCommandList_Close(list));
    ID3D12CommandList *commands[] = {(ID3D12CommandList *)list};
    ID3D12CommandQueue_ExecuteCommandLists(queue, 1, commands);
    HANDLE done = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!done) ExitProcess(21);
    CHECK(ID3D12CommandQueue_Signal(queue, fence, 1));
    CHECK(ID3D12Fence_SetEventOnCompletion(fence, 1, done));
    if (WaitForSingleObject(done, 60000) != WAIT_OBJECT_0 ||
        ID3D12Fence_GetCompletedValue(fence) != 1) ExitProcess(22);
    CloseHandle(done);
    CHECK(ID3D12Device_GetDeviceRemovedReason(dev));
    void *pixels;
    CHECK(ID3D12Resource_Map(buffer, 0, NULL, &pixels));
    HANDLE file = CreateFileW(L"C:\\pixels", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    DWORD n;
    if (!WriteFile(file, pixels, 2048, &n, NULL) || n != 2048) ExitProcess(23);
    CloseHandle(file);
    D3D12_RANGE written = {0,0};
    ID3D12Resource_Unmap(buffer, 0, &written);
    for (int i = 0; GetFileAttributesW(L"C:\\checked") == INVALID_FILE_ATTRIBUTES; ++i) {
        if (i == 600) ExitProcess(24);
        Sleep(50);
    }
    CHECK(ID3D12Device_GetDeviceRemovedReason(dev));
    ID3D12GraphicsCommandList_Release(list);
    ID3D12CommandAllocator_Release(alloc);
    ID3D12DescriptorHeap_Release(heap);
    ID3D12Resource_Release(buffer);
    ID3D12Resource_Release(texture);
    ID3D12Fence_Release(fence);
    ID3D12CommandQueue_Release(queue);
    ID3D12Device_Release(dev);
    ExitProcess(0);
}
