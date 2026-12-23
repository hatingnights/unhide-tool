#include "collectors.hpp"
#include "pid_range.hpp"

#ifndef NOMINMAX
#define NOMINMAX // windows.h's min/max macros collide with std::min/std::max
#endif
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>

#include <algorithm>
#include <thread>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

namespace unhide {
namespace {

// NtQuerySystemInformation is the one function in this tool that is
// resolved dynamically rather than statically linked - not to hide
// anything (the string below is plain, unobfuscated text), but because it
// is a long-undocumented NTDLL export whose exact declaration availability
// varies across SDK versions and toolchains. Resolving it at runtime
// avoids depending on winternl.h happening to declare a compatible
// prototype for whichever compiler builds this.
using NtQuerySystemInformationFn = NTSTATUS(WINAPI*)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);

NtQuerySystemInformationFn ResolveNtQuerySystemInformation() {
    static NtQuerySystemInformationFn fn = []() -> NtQuerySystemInformationFn {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) return nullptr;
        return reinterpret_cast<NtQuerySystemInformationFn>(
            reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQuerySystemInformation")));
    }();
    return fn;
}

constexpr SYSTEM_INFORMATION_CLASS ToSystemInformationClass(int value) {
    return static_cast<SYSTEM_INFORMATION_CLASS>(value);
}

// SystemProcessInformation (5) and SystemExtendedHandleInformation (64) are
// both well-documented-by-convention class numbers used throughout the
// Windows internals tooling community; neither is in every SDK's public
// enum, hence the explicit numeric cast.
constexpr SYSTEM_INFORMATION_CLASS kSystemProcessInformation = ToSystemInformationClass(5);
constexpr SYSTEM_INFORMATION_CLASS kSystemExtendedHandleInformation = ToSystemInformationClass(64);

struct SystemProcessInfoEx {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
};

struct SystemHandleTableEntryInfoEx {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

struct SystemHandleInformationEx {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SystemHandleTableEntryInfoEx Handles[1];
};

std::wstring ToBaseNameW(const WCHAR* fullPath) {
    std::wstring path(fullPath);
    size_t slash = path.find_last_of(L'\\');
    return slash != std::wstring::npos ? path.substr(slash + 1) : path;
}

std::string NarrowUtf8(const std::wstring& wide) {
    if (wide.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed) - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), -1, out.data(), needed, nullptr, nullptr);
    return out;
}

std::string QueryProcessImageBaseName(HANDLE process) {
    WCHAR buf[MAX_PATH] = {};
    DWORD size = MAX_PATH;
    if (!QueryFullProcessImageNameW(process, 0, buf, &size)) return {};
    return NarrowUtf8(ToBaseNameW(buf));
}

// Deliberately does NOT resolve names here. EnumProcesses only returns raw
// PIDs, so the original tool opened a handle and called
// QueryFullProcessImageNameW for every single one of them, on every one of
// the four enumeration sweeps a scan does (two per pass x two passes) -
// hundreds of wasted OpenProcess calls on a typical system, since
// QueryViaToolhelp and QueryViaNtQsi both already receive the executable
// name as part of their normal output, at no extra syscall cost at all.
// This was measured to be the dominant cost of a scan - far more than the
// PID-bruteforce channel. Names are only ever resolved lazily, for the
// (normally zero) PIDs that actually end up being reported as a hit - see
// ResolveProcessName()'s live fallback.
bool QueryViaEnumProcesses(std::set<Pid>& outPids) {
    DWORD pids[4096];
    DWORD bytesNeeded = 0;
    if (!EnumProcesses(pids, sizeof(pids), &bytesNeeded)) return false;

    DWORD count = bytesNeeded / sizeof(DWORD);
    for (DWORD i = 0; i < count; i++) {
        if (pids[i] != 0) outPids.insert(pids[i]);
    }
    return true;
}

bool QueryViaToolhelp(std::set<Pid>& outPids, std::map<Pid, std::string>& outNames) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0) continue;
            outPids.insert(pe.th32ProcessID);
            outNames[pe.th32ProcessID] = NarrowUtf8(pe.szExeFile);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return true;
}

bool QueryViaNtQsi(std::set<Pid>& outPids, std::map<Pid, std::string>& outNames) {
    auto ntQsi = ResolveNtQuerySystemInformation();
    if (!ntQsi) return false;

    ULONG size = 0;
    ntQsi(kSystemProcessInformation, nullptr, 0, &size);
    if (size == 0) return false;

    std::vector<BYTE> buf(static_cast<size_t>(size) + 0x10000);
    NTSTATUS status = ntQsi(kSystemProcessInformation, buf.data(), static_cast<ULONG>(buf.size()), &size);
    if (status < 0) return false;

    BYTE* cursor = buf.data();
    BYTE* end = buf.data() + buf.size();
    while (cursor) {
        if (cursor + sizeof(SystemProcessInfoEx) > end) break;
        auto* entry = reinterpret_cast<SystemProcessInfoEx*>(cursor);

        Pid pid = static_cast<Pid>(reinterpret_cast<ULONG_PTR>(entry->UniqueProcessId));
        if (pid != 0) {
            outPids.insert(pid);
            if (entry->ImageName.Buffer && entry->ImageName.Length > 0 && entry->ImageName.Length < 520) {
                auto* nameBuf = reinterpret_cast<BYTE*>(entry->ImageName.Buffer);
                if (nameBuf >= buf.data() && nameBuf + entry->ImageName.Length <= end) {
                    std::wstring wname(entry->ImageName.Buffer, entry->ImageName.Length / sizeof(WCHAR));
                    outNames[pid] = NarrowUtf8(wname);
                }
            }
        }

        ULONG next = entry->NextEntryOffset;
        if (next == 0) break;
        if (cursor + next > end || next < sizeof(ULONG)) break;
        cursor += next;
    }
    return true;
}

bool QueryViaHandleTable(std::set<Pid>& outPids) {
    auto ntQsi = ResolveNtQuerySystemInformation();
    if (!ntQsi) return false;

    ULONG size = 0;
    ntQsi(kSystemExtendedHandleInformation, nullptr, 0, &size);
    if (size == 0) return false;

    std::vector<BYTE> buf(static_cast<size_t>(size) + 0x10000);
    NTSTATUS status = ntQsi(kSystemExtendedHandleInformation, buf.data(), static_cast<ULONG>(buf.size()), &size);
    if (status < 0) return false;

    auto* info = reinterpret_cast<SystemHandleInformationEx*>(buf.data());
    BYTE* end = buf.data() + buf.size();

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; i++) {
        BYTE* entryEnd = reinterpret_cast<BYTE*>(&info->Handles[i + 1]);
        if (entryEnd > end) break;

        Pid pid = static_cast<Pid>(info->Handles[i].UniqueProcessId);
        outPids.insert(pid);
    }
    return true;
}

struct EnumWindowsContext {
    std::set<Pid>* pids;
};

BOOL CALLBACK EnumWindowsCallback(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<EnumWindowsContext*>(lParam);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != 0) ctx->pids->insert(pid);
    return TRUE;
}

bool QueryViaWindows(std::set<Pid>& outPids) {
    EnumWindowsContext ctx{&outPids};
    return EnumWindows(EnumWindowsCallback, reinterpret_cast<LPARAM>(&ctx)) != 0;
}

unsigned ResolveWorkerCount(unsigned requested, size_t workItems) {
    unsigned n = requested != 0 ? requested : std::max(1u, std::thread::hardware_concurrency());
    n = std::min(n, 16u); // sane cap regardless of what the machine reports
    n = static_cast<unsigned>(std::min<size_t>(n, std::max<size_t>(workItems, 1)));
    return std::max(1u, n);
}

void BruteforceLivePids(Pid pidMin, Pid pidMax, Pid pidStep, unsigned requestedThreads, std::set<Pid>& outLive) {
    std::vector<Pid> candidates = PidRange(pidMin, pidMax, pidStep);
    if (candidates.empty()) return;

    unsigned workerCount = ResolveWorkerCount(requestedThreads, candidates.size());

    // Each worker only ever writes to its own slot - no shared mutable
    // state, no locking needed. ProcessExists() itself only reads process
    // state through independent handles, so it's safe to call concurrently.
    std::vector<std::vector<Pid>> perWorker(workerCount);
    std::vector<std::thread> workers;
    workers.reserve(workerCount);

    size_t chunk = (candidates.size() + workerCount - 1) / workerCount;
    for (unsigned w = 0; w < workerCount; w++) {
        size_t begin = static_cast<size_t>(w) * chunk;
        size_t end = std::min(candidates.size(), begin + chunk);
        if (begin >= end) continue;

        workers.emplace_back([&candidates, begin, end, &perWorker, w]() {
            auto& out = perWorker[w];
            for (size_t i = begin; i < end; i++) {
                if (ProcessExists(candidates[i])) out.push_back(candidates[i]);
            }
        });
    }
    for (auto& t : workers) t.join();

    for (auto& out : perWorker) outLive.insert(out.begin(), out.end());
}

} // namespace

bool ProcessExists(Pid pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;

    bool sameProcess = GetProcessId(h) == pid;
    bool alive = sameProcess;
    if (sameProcess) {
        DWORD exitCode = 0;
        alive = GetExitCodeProcess(h, &exitCode) && exitCode == STILL_ACTIVE;
    }
    CloseHandle(h);
    return alive;
}

std::string ResolveProcessName(Pid pid, const std::map<Pid, std::string>& namesA, const std::map<Pid, std::string>& namesB) {
    if (auto it = namesA.find(pid); it != namesA.end() && !it->second.empty()) return it->second;
    if (auto it = namesB.find(pid); it != namesB.end() && !it->second.empty()) return it->second;

    if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
        std::string name = QueryProcessImageBaseName(h);
        CloseHandle(h);
        if (!name.empty()) return name;
    }
    return "(unknown)";
}

bool IsRunningElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;

    TOKEN_ELEVATION elevation{};
    DWORD size = sizeof(elevation);
    bool elevated = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
                     elevation.TokenIsElevated != 0;
    CloseHandle(token);
    return elevated;
}

CollectionResult CollectOnePass(const CollectionOptions& options) {
    CollectionResult result;
    auto& snap = result.snapshot;
    auto& diag = result.diag;

    diag.enumProcOk = QueryViaEnumProcesses(snap.enumProc);
    diag.toolhelpOk = QueryViaToolhelp(snap.toolhelp, result.names);
    diag.ntQsiOk = QueryViaNtQsi(snap.ntQsi, result.names);

    if (!options.skipBruteforce) {
        BruteforceLivePids(options.pidMin, options.pidMax, options.pidStep, options.threads, snap.live);
    }

    // Re-query the three enumeration APIs after the (comparatively slow)
    // bruteforce sweep and merge both readings, so a process that started
    // or exited mid-sweep isn't mistaken for a hidden one.
    std::set<Pid> enumProc2, toolhelp2, ntQsi2;
    std::map<Pid, std::string> names2;
    QueryViaEnumProcesses(enumProc2);
    QueryViaToolhelp(toolhelp2, names2);
    QueryViaNtQsi(ntQsi2, names2);
    snap.enumProc.insert(enumProc2.begin(), enumProc2.end());
    snap.toolhelp.insert(toolhelp2.begin(), toolhelp2.end());
    snap.ntQsi.insert(ntQsi2.begin(), ntQsi2.end());
    for (auto& [pid, name] : names2) {
        if (!name.empty() && !result.names.count(pid)) result.names[pid] = name;
    }

    diag.handleTableOk = QueryViaHandleTable(snap.handleTable);
    diag.windowsOk = QueryViaWindows(snap.windowOwners);

    return result;
}

} // namespace unhide
