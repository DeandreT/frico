// SPDX-License-Identifier: MIT
// Disposable Frame VM only. The controller verifies the Pulse route.
#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <functiondiscoverykeys_devpkey.h>
#include <stdio.h>

#define CHECK(call) do { HRESULT hr = (call); \
    if (FAILED(hr)) { fprintf(logfile, "%s: %08lx\n", #call, (DWORD)hr); return 1; } \
} while (0)

int main(void) {
    char guard[32];
#ifdef FRICO_ALSA_LOOPBACK
    if (GetEnvironmentVariableA("FRICO_ALSA_VM", guard, sizeof guard) != 8 ||
        strcmp(guard, "loopback")) return 2;
    const UINT64 muted = 0x1972debc864a30f5ULL;
#else
    if (GetEnvironmentVariableA("FRICO_MONO_VM", guard, sizeof guard) != 8 ||
        strcmp(guard, "isolated")) return 2;
    const UINT64 muted = 0xb451ac970f36de82ULL;
#endif
    FILE *logfile = fopen("C:\\capture.log", "w");
    if (!logfile) return 3;
    setbuf(logfile, NULL);
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED));
    IMMDeviceEnumerator *devices;
    IMMDevice *device;
    IPropertyStore *store;
    PROPVARIANT name = {0};
    CHECK(CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL,
                           &IID_IMMDeviceEnumerator, (void **)&devices));
    CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(devices, eCapture, eMultimedia, &device));
    LPWSTR original;
    CHECK(IMMDevice_GetId(device, &original));
    CHECK(IMMDevice_OpenPropertyStore(device, STGM_READ, &store));
    CHECK(IPropertyStore_GetValue(store, &PKEY_Device_FriendlyName, &name));
    if (name.vt != VT_LPWSTR || !name.pwszVal || !*name.pwszVal) return 4;
    fprintf(logfile, "Default eCapture/eMultimedia label=%s\n",
            wcsstr(name.pwszVal, L"PICO4_Test_Mono") ? "PICO4_Test_Mono" :
            wcsstr(name.pwszVal, L"PulseAudio") ? "PulseAudio" : "other");
    PropVariantClear(&name);
    IPropertyStore_Release(store);
    IAudioClient *client;
    IAudioCaptureClient *capture;
    WAVEFORMATEX *mix;
    CHECK(IMMDevice_Activate(device, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&client));
    CHECK(IAudioClient_GetMixFormat(client, &mix));
    fprintf(logfile, "Mix channels=%u rate=%lu\n", mix->nChannels, mix->nSamplesPerSec);
    CoTaskMemFree(mix);
    WAVEFORMATEX format = {WAVE_FORMAT_PCM, 1, 48000, 96000, 2, 16, 0};
    CHECK(IAudioClient_Initialize(client, AUDCLNT_SHAREMODE_SHARED,
                                  AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, 5000000, 0, &format, NULL));
    CHECK(IAudioClient_GetService(client, &IID_IAudioCaptureClient, (void **)&capture));
    fprintf(logfile, "Shared PCM channels=1 rate=48000\n");
    ULONGLONG limit = GetTickCount64() + 15000;
    while (GetFileAttributesA("C:\\route-ok") == INVALID_FILE_ATTRIBUTES) {
        if (GetTickCount64() > limit) return 5;
        Sleep(20);
    }
    CHECK(IAudioClient_Start(client));
    // Each bit is held for eight frames. Check all eight possible alignments.
    const UINT64 words[] = {0x536de20b943ac791ULL, 0xb451ac970f36de82ULL,
                            muted, 0x732905decb619a4fULL};
    for (int stage = 0; stage < 4; ++stage) {
        fprintf(logfile, "REQUEST %d\n", stage);
        char ack[] = "C:\\phase0";
        ack[8] += stage;
        ULONGLONG deadline = GetTickCount64() + 30000;
        UINT64 bits[8] = {0};
        UINT32 frames = 0, clean = 0, hits = 0, nonzero = 0, gaps = 0, signs = 0, prior = 0;
        int peak = 0;
        BOOL ready = FALSE;
        while (stage == 2 ? frames < 144000 : hits < 16) {
            if (GetTickCount64() > deadline) {
                fprintf(logfile, "Timeout phase=%d frames=%u clean=%u hits=%u\n", stage, frames, clean, hits);
                return 6;
            }
            if (!ready) ready = GetFileAttributesA(ack) != INVALID_FILE_ATTRIBUTES;
            UINT32 n;
            CHECK(IAudioCaptureClient_GetNextPacketSize(capture, &n));
            if (!n) { Sleep(5); continue; }
            BYTE *data;
            DWORD flags;
            CHECK(IAudioCaptureClient_GetBuffer(capture, &data, &n, &flags, NULL, NULL));
            if (flags & AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY) {
                clean = 0;
                if (frames >= 48000) ++gaps;
            }
            for (UINT32 i = 0; ready && i < n; ++i) {
                int value = (flags & AUDCLNT_BUFFERFLAGS_SILENT) ? 0 : ((short *)data)[i];
                UINT64 *word = &bits[frames++ % 8];
                // Allow queued pre-mute packets to drain before measuring.
                if (stage == 2 && frames <= 48000) continue;
                if (value) ++nonzero;
                if (abs(value) > peak) peak = abs(value);
                *word = (*word >> 1) | ((UINT64)(value > 0) << 63);
                clean = abs(value) > 256 ? clean + 1 : 0;
                if (*word == words[stage]) ++signs;
                if (stage == 2 && (*word == words[0] || *word == words[1])) ++prior;
                if (clean >= 512 && *word == words[stage]) ++hits;
            }
            CHECK(IAudioCaptureClient_ReleaseBuffer(capture, n));
        }
        if (stage == 2)
            fprintf(logfile, "MUTE %s frames=%u nonzero=%u peak=%d hits=%u signs=%u prior=%u gaps=%u\n",
                    nonzero || gaps ? "FAIL" : "PASS", frames - 48000, nonzero, peak, hits, signs, prior, gaps);
        else
            fprintf(logfile, "PASS phase=%d frames=%u hits=%u peak=%d\n", stage, frames, hits, peak);
        IMMDevice *current;
        LPWSTR id;
        CHECK(IMMDeviceEnumerator_GetDefaultAudioEndpoint(devices, eCapture, eMultimedia, &current));
        CHECK(IMMDevice_GetId(current, &id));
        if (wcscmp(original, id)) return 7;
        CoTaskMemFree(id);
        IMMDevice_Release(current);
    }
    CoTaskMemFree(original);
    fprintf(logfile, "DEFAULT-STABLE\n");
#ifdef FRICO_ALSA_LOOPBACK
    limit = GetTickCount64() + 15000;
    while (GetFileAttributesA("C:\\restored-ok") == INVALID_FILE_ATTRIBUTES) {
        if (GetTickCount64() > limit) return 8;
        Sleep(20);
    }
#endif
    CHECK(IAudioClient_Stop(client));
    IAudioCaptureClient_Release(capture);
    IAudioClient_Release(client);
    IMMDevice_Release(device);
    IMMDeviceEnumerator_Release(devices);
    CoUninitialize();
    fprintf(logfile, "WASAPI-DONE\n");
    return fclose(logfile) != 0;
}
