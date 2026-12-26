// SPDX-License-Identifier: MIT
// Fixed AMD64 Windows client: a borderless window with real GDI text.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static BYTE rows[5];
static HFONT font;
static BOOL drawn;

static LRESULT CALLBACK window(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT area = {0, 0, 320, 240};
        FillRect(dc, &area, GetStockObject(BLACK_BRUSH));
        HGDIOBJ old = SelectObject(dc, font);
        WCHAR face[LF_FACESIZE];
        TEXTMETRICW metrics;
        if (!old || !GetTextFaceW(dc, LF_FACESIZE, face) ||
            lstrcmpW(face, L"DejaVu Sans") || !GetTextMetricsW(dc, &metrics) ||
            !(metrics.tmPitchAndFamily & TMPF_TRUETYPE))
            ExitProcess(12);
        SetTextColor(dc, RGB(255, 255, 255));
        SetBkMode(dc, TRANSPARENT);
        if (!TextOutW(dc, 12, 5, L"Frico Desktop", 13)) ExitProcess(13);
        SelectObject(dc, old);
        for (int y = 0; y < 5; ++y)
            for (int x = 0; x < 8; ++x) {
                RECT tile = {40*x, 40*y+40, 40*x+40, 40*y+80};
                SetDCBrushColor(dc, rows[y] & (1 << x) ? RGB(255,0,0) : RGB(0,0,255));
                if (!FillRect(dc, &tile, GetStockObject(DC_BRUSH))) ExitProcess(14);
            }
        EndPaint(hwnd, &ps);
        drawn = TRUE;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void WINAPI desktop_entry(void) {
    DWORD n;
    HANDLE input = CreateFileW(L"Z:\\challenge", GENERIC_READ, 0, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (!ReadFile(input, rows, sizeof rows, &n, NULL) || n != sizeof rows)
        ExitProcess(10);
    CloseHandle(input);
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = window;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"FricoDesktop";
    if (!RegisterClassW(&wc)) ExitProcess(11);
    font = CreateFontW(-24, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                       OUT_TT_ONLY_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY,
                       DEFAULT_PITCH, L"DejaVu Sans");
    HWND hwnd = CreateWindowExW(WS_EX_TOPMOST, wc.lpszClassName, L"Frico",
                                WS_POPUP | WS_VISIBLE, 0, 0, 320, 240,
                                NULL, NULL, wc.hInstance, NULL);
    if (!hwnd || !UpdateWindow(hwnd)) ExitProcess(15);
    BOOL ready = FALSE;
    for (int tick = 0; tick < 1800; tick++) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (!ready && drawn && IsWindowVisible(hwnd) && GdiFlush()) {
            HANDLE file = CreateFileW(L"Z:\\run\\gfx\\painted", GENERIC_WRITE, 0,
                                      NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
            if (file == INVALID_HANDLE_VALUE) ExitProcess(16);
            CloseHandle(file);
            ready = TRUE;
        }
        if (ready && GetFileAttributesW(L"Z:\\run\\gfx\\captured") != INVALID_FILE_ATTRIBUTES) {
            DestroyWindow(hwnd);
            DeleteObject(font);
            ExitProcess(0);
        }
        Sleep(50);
    }
    ExitProcess(17);
}
