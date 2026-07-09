# DllInjector

A small loader for binary analysis. It starts a target process **suspended**, injects a
helper DLL into it, and then resumes the process. The DLL is meant to hook the target's
anti-debug checks, so a suspicious binary keeps running normally under a debugger instead
of detecting it and bailing out.

In short: the injection happens before the target executes a single instruction, so your
anti-anti-debug DLL is already in place when the binary starts its checks.

## Usage

```
DllInjector.exe <process.exe> <payload.dll>
```

- `process.exe` - the binary to analyze
- `payload.dll` - the DLL to inject (your hooks live here)

Build the same architecture as the target (x86 -> 32-bit target, x64 -> 64-bit target).

## How it works

1. `CreateProcessW` with `CREATE_SUSPENDED` - the target is frozen.
2. `VirtualAllocEx` + `WriteProcessMemory` - the DLL path is written into the target.
3. `CreateRemoteThread` on `LoadLibraryW` - the DLL loads inside the target.
4. `ResumeThread` - the target runs with the hooks already active.

## Build

Open `DllInjector.sln` in Visual Studio 2022 and build. Configurations: Debug/Release, x86/x64.

## Note

Research tool. Run it only inside an isolated environment (VM / sandbox) against binaries
you are authorized to analyze.
