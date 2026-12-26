// SPDX-License-Identifier: MIT
// Freestanding windowless PE. The launcher can create a separate console.
#if !defined(__x86_64__) || !defined(_WIN64)
#error Build a Windows x64 PE
#endif
typedef unsigned long DWORD;
typedef void *HANDLE;
__declspec(dllimport) HANDLE CreateFileW(const unsigned short *, DWORD, DWORD,
                                        void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) int CloseHandle(HANDLE);
__declspec(dllimport) int WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) void ExitProcess(DWORD);
__declspec(dllimport) HANDLE LoadLibraryW(const unsigned short *);
__declspec(dllimport) void *GetProcAddress(HANDLE, const char *);
__declspec(dllimport) void Sleep(DWORD);
__declspec(dllimport) DWORD GetEnvironmentVariableA(const char *, char *, DWORD);

static HANDLE output;
static void emit(const char *s, DWORD n) {
    DWORD count = 0;
    if (!WriteFile(output, s, n, &count, 0) || count != n)
        ExitProcess(7);
}

void start(void) {
    char buf[16] = {0};
    DWORD n = GetEnvironmentVariableA("FRICO_CHALLENGE", buf, sizeof(buf));
    if (!n || n >= sizeof(buf) || GetEnvironmentVariableA("SteamGameId", 0, 0) ||
        GetEnvironmentVariableA("SteamAppId", 0, 0))
        ExitProcess(8);
    output = CreateFileW(L"C:\\result.txt", 0x40000000, 1, 0, 1, 0x80, 0);
    for (DWORD i = 0; i < n; ++i)
        buf[i] = '9' - (buf[i] - '0');
    emit("X64=", 4);
    emit(buf, n);
    emit("\n", 1);
    // Let Valve's loader choose the bridge before inspecting its exports.
    HANDLE api = LoadLibraryW(L"openvr_api.dll");
    typedef unsigned int (*Init)(int *, int);
    Init init = (Init)GetProcAddress(api, "VR_InitInternal");
    if (!api || !init)
        ExitProcess(9);
    int error = 0;
    init(&error, 3); // VRApplication_Background
    if (error < 1 || error > 999)
        ExitProcess(10);
    char result[] = "OPENVR=000\n";
    for (int i = 9; i >= 7; --i) {
        result[i] += error % 10;
        error /= 10;
    }
    emit(result, sizeof(result) - 1);
    // Keep the pair mapped for inspection even if the loader unloaded it.
    HANDLE dll = LoadLibraryW(L"C:\\vrclient\\bin\\vrclient_x64.dll");
    if (dll && GetProcAddress(dll, "VRClientCoreFactory"))
        emit("FACTORY\n", 8);
    if (!CloseHandle(output))
        ExitProcess(11);
    Sleep(6000);
    ExitProcess(37);
}
