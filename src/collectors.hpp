#pragma once

// Windows-API-touching collectors. This is the only layer that talks to the
// operating system; everything it produces is plain data (unhide::RawSnapshot)
// that the pure logic in include/unhide/analysis.hpp then classifies. Kept
// deliberately separate so the classification logic can be unit tested
// without a Windows system to run against.
//
// Every API used here is statically linked under its real, public name.
// The original tool resolved every one of these - including completely
// ordinary ones like OpenProcess and CloseHandle - at runtime via
// GetProcAddress against an XOR-"encrypted" string table. That bought this
// tool nothing: none of these names are secret, a disassembler recovers
// them from the GetProcAddress call sites just as easily, and the one
// practical effect is that AV/EDR heuristics are more likely to flag a
// security *research* tool as suspicious for looking like it's hiding its
// imports. Removed.

#include "unhide/analysis.hpp"

#include <map>
#include <string>

namespace unhide {

struct CollectionDiagnostics {
    bool enumProcOk = false;
    bool toolhelpOk = false;
    bool ntQsiOk = false;
    bool handleTableOk = false;
    bool windowsOk = false;
};

struct CollectionOptions {
    Pid pidMin = 8;
    Pid pidMax = 65535;
    // Windows NT allocates process (and thread) IDs as multiples of 4, so
    // stepping by 4 still covers every PID that can actually exist while
    // skipping three out of every four OpenProcess calls that could only
    // ever fail. Override to 1 to brute-force every integer regardless.
    Pid pidStep = 4;
    // Worker threads for the bruteforce sweep. 0 = auto (hardware
    // concurrency, capped to a sane maximum).
    unsigned threads = 0;
    bool skipBruteforce = false;
};

struct CollectionResult {
    RawSnapshot snapshot;
    std::map<Pid, std::string> names;
    CollectionDiagnostics diag;
};

// Gathers one full pass: the three enumeration APIs, the system handle
// table, the EnumWindows sweep, and (unless skipped) the OpenProcess PID
// bruteforce that backs the `live`/hiddenBruteforce channel. The three
// enumeration APIs are re-queried after the (comparatively slow) bruteforce
// sweep and merged with the first reading, so a process that merely
// started or exited while the sweep was running doesn't look hidden.
CollectionResult CollectOnePass(const CollectionOptions& options);

// Re-checks, right now, whether a specific PID is still alive. This is the
// function wired into ClassifyStable's injected `isAlive` liveness gate.
bool ProcessExists(Pid pid);

// Best-effort resolution of a PID's executable base name: tries the two
// name maps collected alongside each pass first, then falls back to a
// fresh QueryFullProcessImageNameW call. Returns "(unknown)" if nothing
// resolves (e.g. the process has since exited, or access is denied).
std::string ResolveProcessName(Pid pid, const std::map<Pid, std::string>& namesA, const std::map<Pid, std::string>& namesB);

// True if the current process token is elevated (running as Administrator).
// The handle-table channel in particular sees far fewer handles without
// elevation; callers should warn the user rather than silently under-report.
bool IsRunningElevated();

} // namespace unhide
