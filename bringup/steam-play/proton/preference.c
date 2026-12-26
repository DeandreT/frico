// SPDX-License-Identifier: MIT
// A fresh application preference, never a Steam or Wine configuration key.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

void WINAPI preference_entry(void) {
    const WCHAR key[] = L"Software\\Frico\\ColdBoot";
    const WCHAR path[] = L"C:\\frico-preference.txt";
    char expected[33], stored[34];
    DWORD size, type, disposition;
    HKEY app;
    HANDLE file;
    if (GetEnvironmentVariableA("FRICO_VALUE", expected, sizeof expected) != 32)
        ExitProcess(10);
    if (GetEnvironmentVariableA("FRICO_WRITE", NULL, 0)) {
        file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
        if (file == INVALID_HANDLE_VALUE) ExitProcess(11);
        if (!WriteFile(file, expected, 32, &size, NULL) || size != 32 ||
            !CloseHandle(file)) ExitProcess(12);
        if (RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, NULL, REG_OPTION_NON_VOLATILE,
                            KEY_SET_VALUE, NULL, &app, &disposition) ||
            disposition != REG_CREATED_NEW_KEY) ExitProcess(13);
        if (RegSetValueExA(app, "Preference", 0, REG_SZ, (BYTE *)expected, sizeof expected) ||
            RegCloseKey(app)) ExitProcess(14);
        // Allow mountmgr's periodic flush to run; do not force RegFlushKey.
        Sleep(40000);
    }
    file = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE || !ReadFile(file, stored, sizeof stored, &size, NULL)
        || size != 32 || !CloseHandle(file)) ExitProcess(15);
    for (DWORD i = 0; i < 32; ++i)
        if (stored[i] != expected[i]) ExitProcess(16);
    size = sizeof stored;
    if (RegGetValueW(HKEY_CURRENT_USER, key, L"Preference", RRF_RT_REG_SZ,
                     &type, NULL, &size) || size != 33 * sizeof(WCHAR)) ExitProcess(17);
    WCHAR value[33];
    if (RegGetValueW(HKEY_CURRENT_USER, key, L"Preference", RRF_RT_REG_SZ,
                     &type, value, &size) || type != REG_SZ || size != sizeof value)
        ExitProcess(18);
    for (DWORD i = 0; i < 33; ++i)
        if (value[i] != (WCHAR)expected[i]) ExitProcess(19);
    ExitProcess(0);
}
