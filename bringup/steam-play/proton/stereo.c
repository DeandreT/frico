// SPDX-License-Identifier: MIT
// Offline VM only: shared-mode WASAPI on the default multimedia endpoint.
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdio.h>

#define CHECK(call) do { HRESULT hr = (call); \
    if (FAILED(hr)) { fprintf(logfile, "%s: %08lx\n", #call, (DWORD)hr); return 1; } \
} while (0)

int main(void) {
    FILE *logfile = fopen("C:\\render.log", "w");
    if (!logfile) return 2;
    setbuf(logfile, NULL);
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    IMMDeviceEnumerator *devices;
    IMMDevice *device;
    IAudioClient *client;
    IAudioRenderClient *render;
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                           &IID_IMMDeviceEnumerator, (void **)&devices));
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(devices, eRender, eMultimedia, &device));
    CHECK(IMMDevice_Activate(device, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&client));
    WAVEFORMATEX format = {WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0};
    CHECK(IAudioClient_Initialize(client, AUDCLNT_SHAREMODE_SHARED,
                                  AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, 5000000, 0, &format, NULL));
    CHECK(IAudioClient_GetService(client, &IID_IAudioRenderClient, (void **)&render));
    UINT32 capacity;
    CHECK(IAudioClient_GetBufferSize(client, &capacity));
    fprintf(logfile, "WASAPI buffer %u frames\n", capacity);
    const UINT32 total = 48000 * 6;
    ULONGLONG deadline = GetTickCount64() + 45000;
    UINT32 sent = 0;
    for (;;) {
        if (GetTickCount64() > deadline) return 3;
        UINT32 queued;
        CHECK(IAudioClient_GetCurrentPadding(client, &queued));
        if (sent == total && !queued) break;
        UINT32 count = min(capacity - queued, total - sent);
        if (!count) { Sleep(10); continue; }
        BYTE *data;
        CHECK(IAudioRenderClient_GetBuffer(render, count, &data));
        short *pcm = (short *)data;
        for (UINT32 i = 0; i < count; ++i) {
            unsigned bit = ((sent + i) / 8) % 64;
            *pcm++ = (0x536de20b943ac791ULL >> bit) & 1 ? 4096 : -4096;
            *pcm++ = (0xb451ac970f36de82ULL >> bit) & 1 ? 4096 : -4096;
        }
        CHECK(IAudioRenderClient_ReleaseBuffer(render, count, 0));
        if (!sent) CHECK(IAudioClient_Start(client));
        sent += count;
        Sleep(10);
    }
    CHECK(IAudioClient_Stop(client));
    IAudioRenderClient_Release(render);
    IAudioClient_Release(client);
    IMMDevice_Release(device);
    IMMDeviceEnumerator_Release(devices);
    CoUninitialize();
    fprintf(logfile, "WASAPI-DONE %u\n", sent);
    return fclose(logfile) != 0;
}
