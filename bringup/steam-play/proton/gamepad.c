// SPDX-License-Identifier: MIT
// Guest only. No game, input injection or mappings in the Windows process.
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <dinput.h>
#include <xinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static IDirectInput8A *input;
static IDirectInputDevice8A *pad;
static FILE *logfile;

static BOOL CALLBACK found(const DIDEVICEINSTANCEA *instance, void *unused) {
    fprintf(logfile, "DirectInput %s\n", instance->tszProductName);
    HRESULT hr = IDirectInput8_CreateDevice(input, &instance->guidInstance, &pad, NULL);
    if (FAILED(hr)) return DIENUM_CONTINUE;
    hr = IDirectInputDevice8_SetDataFormat(pad, &c_dfDIJoystick);
    if (SUCCEEDED(hr))
        hr = IDirectInputDevice8_SetCooperativeLevel(pad, NULL, DISCL_BACKGROUND | DISCL_NONEXCLUSIVE);
    if (SUCCEEDED(hr)) hr = IDirectInputDevice8_Acquire(pad);
    if (SUCCEEDED(hr)) return DIENUM_STOP;
    fprintf(logfile, "Acquire failed %08lx\n", (DWORD)hr);
    IDirectInputDevice8_Release(pad);
    pad = NULL;
    return DIENUM_CONTINUE;
}

static int mark(const char *path) {
    HANDLE marker = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    if (marker == INVALID_HANDLE_VALUE) return 40;
    CloseHandle(marker);
    return 0;
}

int main(void) {
    const char *markers[] = {"C:\\idle", "C:\\pressed", "C:\\released", "C:\\centered",
                             "C:\\back-idle", "C:\\back-pressed", "C:\\back-released", "C:\\back-centered"};
    const char *mode = getenv("FRICO_HOT");
    int hot = mode && !strcmp(mode, "1");
    const LONG axes[] = {0, 32767, -32768, 0};
    logfile = fopen("C:\\pad.log", "w");
    if (!logfile) return 10;
    setbuf(logfile, NULL);
    HRESULT hr = DirectInput8Create(GetModuleHandle(NULL), DIRECTINPUT_VERSION,
                                    &IID_IDirectInput8A, (void **)&input, NULL);
    fprintf(logfile, "DirectInput8Create %08lx\n", (DWORD)hr);
    int use_xinput = -1;
    for (int index = 0; index < (hot ? 8 : 4); ++index) {
        int step = index % 4;
        if (hot) fprintf(logfile, "client %lu index %d\n", GetCurrentProcessId(), index);
        ULONGLONG start = GetTickCount64();
        LONG previous = 99999;
        int last_button = -1;
        for (;;) {
            if (GetTickCount64() - start > (step ? 20000 : 60000)) return 20 + step;
            if (!step && use_xinput < 0) {
                XINPUT_STATE state;
                DWORD status = XInputGetState(0, &state);
                if (status == ERROR_SUCCESS) use_xinput = 1;
                else if (!hot && SUCCEEDED(hr)) {
                    IDirectInput8_EnumDevices(input, DI8DEVCLASS_GAMECTRL, found, NULL, DIEDFL_ATTACHEDONLY);
                    if (pad) use_xinput = 0;
                }
                if (use_xinput < 0) { Sleep(500); continue; }
                fprintf(logfile, "XInput slot 0 status %lu; using %s\n", status,
                        use_xinput ? "XInput" : "DirectInput 8");
            }
            LONG x;
            int button;
            if (use_xinput) {
                XINPUT_STATE state;
                DWORD status = XInputGetState(0, &state);
                if (index == 4 && status == ERROR_DEVICE_NOT_CONNECTED) {
                    Sleep(50);
                    continue;
                }
                if (status) return 30;
                x = state.Gamepad.sThumbLX;
                button = !!(state.Gamepad.wButtons & XINPUT_GAMEPAD_A);
            } else {
                DIJOYSTATE state;
                IDirectInputDevice8_Poll(pad);
                if (FAILED(IDirectInputDevice8_GetDeviceState(pad, sizeof state, &state))) return 31;
                x = state.lX - 32768;
                button = !!(state.rgbButtons[0] & 0x80);
            }
            if (previous != x || last_button != button)
                fprintf(logfile, "step %d X %ld button %d\n", step, x, button);
            previous = x;
            last_button = button;
            int match = x == axes[step];
#ifdef FRICO_HOGP
            // Symmetric -127..127 maps to the midpoint of a 65536-value range.
            if (!axes[step] && x == -1) match = 1;
#endif
            if (match && button == (step == 1)) break;
            Sleep(50);
        }
        if (mark(markers[index])) return 40;
        if (hot && index == 1) {
            ULONGLONG deadline = GetTickCount64() + 45000;
            for (;;) {
                XINPUT_STATE state;
                DWORD status = XInputGetState(0, &state);
                if (status == ERROR_DEVICE_NOT_CONNECTED) {
                    fprintf(logfile, "XInput slot 0 disconnected %lu\n", status);
                    break;
                }
                if (status || GetTickCount64() >= deadline) return 32;
                Sleep(50);
            }
            if (mark("C:\\disconnected")) return 40;
            index = 3;  // Resume with an unpressed neutral sample.
        }
    }
    if (pad) {
        IDirectInputDevice8_Unacquire(pad);
        IDirectInputDevice8_Release(pad);
    }
    if (SUCCEEDED(hr)) IDirectInput8_Release(input);
    fclose(logfile);
    return 0;
}
