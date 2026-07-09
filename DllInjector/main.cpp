// DllInjector
// Dll to remote process loader: start the target suspended, place the hooking DLL, then resume.
// For analysis in an isolated environment only.

#include <Windows.h>
#include <cstdio>

typedef int int32;

#define LOG_INFO(fmt, ...) ::printf("[+] " fmt "\n", __VA_ARGS__)
#define LOG_FAIL(fmt, ...) ::printf("[-] " fmt "\n", __VA_ARGS__)

// String length without the terminator
int32 StrLen(const wchar_t* str) {
    if (!str) return 0;
    int32 n = 0;
    while (str[n] != L'\0') n++;
    return n;
}

// Exists and is a file
bool FileExists(const wchar_t* path) {
    if (!path) return false;
    DWORD attr = GetFileAttributesW(path);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

// Inject a DLL via LoadLibraryW on a remote thread
bool InjectDll(HANDLE process, const wchar_t* dllPath) {

    if (!dllPath || !FileExists(dllPath)) {
        LOG_FAIL("Dll not found : %ls", dllPath ? dllPath : L"(null)");
        return false;
    }

    // LoadLibraryW sits at the same address in every process
    void* loadLibrary = (void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    if (!loadLibrary) {
        LOG_FAIL("Can't get LoadLibraryW ptr");
        return false;
    }

    int32 len = StrLen(dllPath);
    if (len < 1) {
        LOG_FAIL("Empty dll path");
        return false;
    }
    SIZE_T bytes = (SIZE_T)(len + 1) * sizeof(wchar_t);

    bool result = false;

    // Buffer in the target that holds the DLL path
    void* remote = VirtualAllocEx(process, nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!remote) {
        LOG_FAIL("VirtualAllocEx failed : %lu", GetLastError());
        return false;
    }

    SIZE_T written = 0;
    if (WriteProcessMemory(process, remote, dllPath, bytes, &written) && written == bytes) {

        DWORD tid = 0;
        HANDLE thread = CreateRemoteThread(process, nullptr, 0,
            (LPTHREAD_START_ROUTINE)loadLibrary, remote, 0, &tid);

        // CreateRemoteThread returns NULL on failure, not INVALID_HANDLE_VALUE
        if (!thread) {
            LOG_FAIL("CreateRemoteThread failed : %lu", GetLastError());
        }
        else {
            LOG_INFO("Remote thread created, id : %lu", tid);
            // wait for LoadLibraryW, then the buffer is safe to free
            WaitForSingleObject(thread, INFINITE);
            CloseHandle(thread);
            result = true;
        }
    }
    else {
        LOG_FAIL("WriteProcessMemory failed : %lu", GetLastError());
    }

    // the path is only needed while LoadLibraryW runs
    VirtualFreeEx(process, remote, 0, MEM_RELEASE);
    return result;
}

// Usage: DllInjector.exe <process.exe> <payload.dll>
int wmain(int argc, wchar_t** argv) {

    if (argc < 3) {
        LOG_FAIL("Usage: %ls <process.exe> <payload.dll>", argc > 0 ? argv[0] : L"DllInjector.exe");
        return 1;
    }

    const wchar_t* targetExe = argv[1];
    const wchar_t* targetDll = argv[2];

    STARTUPINFOW sti = { 0 };
    sti.cb = sizeof(sti);
    PROCESS_INFORMATION pi = { 0 };

    // CREATE_SUSPENDED: hooks land before the target runs its first instruction
    if (!CreateProcessW(targetExe, nullptr, nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED, nullptr, nullptr, &sti, &pi)) {
        LOG_FAIL("Failed to start process to analyze : %ls", targetExe);
        return 1;
    }

    bool injected = InjectDll(pi.hProcess, targetDll);
    LOG_INFO("Inject : %ls", injected ? L"+" : L"-");

    // injection failed - do not let the target run
    if (!injected) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 1;
    }

    // hooks are in place - resume the target
    ResumeThread(pi.hThread);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
