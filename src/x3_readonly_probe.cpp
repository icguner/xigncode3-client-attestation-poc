// x3_readonly_probe.cpp
//
// Non-weaponized, read-only inspection probe for X3's A0 / API-6 attestation
// exposure in Knight Online (Windows).
//
// What this program does:
//   * --file <path>       Parses an x3.xem file statically and lists its PE
//                         export ordinals/RVAs. No code is executed.
//   * --process <name|pid> Uses read-only process inspection:
//                         Toolhelp32 module snapshot + ReadProcessMemory +
//                         VirtualQueryEx. It prints the loaded x3.xem module
//                         range, export metadata, and whether the XXbSystem
//                         slot at x3.xem+0x2A904C is a readable pointer.
//
// What this program explicitly does NOT do:
//   * no WriteProcessMemory / VirtualProtectEx / code patching / injection
//   * no API-6 invocation, challenge generation, A0 answer generation, or
//     signing (no cryptographic material or network code is present)
//   * no game-server traffic, no automation, no aimbot/ESP, no credential use
//
// It requests only read/query access rights (PROCESS_VM_READ plus
// PROCESS_QUERY_INFORMATION, or PROCESS_QUERY_LIMITED_INFORMATION as fallback)
// and needs no elevated privileges when inspecting a same-user process.

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

constexpr uint32_t kX3SystemSlotRva = 0x2A904C;
constexpr size_t kMaxExportsToPrint = 64;
constexpr size_t kMaxExportName = 96;

struct ExportEntry {
    uint32_t ordinal = 0;
    uint32_t rva = 0;
    std::string name;
};

struct PeSummary {
    bool ok = false;
    uint16_t machine = 0;
    uint32_t imageBase = 0;
    uint32_t sizeOfImage = 0;
    uint32_t exportRva = 0;
    uint32_t exportSize = 0;
    std::vector<ExportEntry> exports;
};

std::string lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool read_u16(const uint8_t* p, size_t size, size_t off, uint16_t& out) {
    if (off + 2 > size) return false;
    std::memcpy(&out, p + off, 2);
    return true;
}

bool read_u32(const uint8_t* p, size_t size, size_t off, uint32_t& out) {
    if (off + 4 > size) return false;
    std::memcpy(&out, p + off, 4);
    return true;
}

bool read_file_bytes(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    const std::streamoff len = f.tellg();
    if (len <= 0 || len > (256LL * 1024 * 1024)) return false;
    f.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(len));
    f.read(reinterpret_cast<char*>(out.data()), len);
    return f.good();
}

// Map an RVA to a file offset using the section table (for on-disk PEs).
bool rva_to_file_offset(const std::vector<uint8_t>& data, uint32_t ntOff,
                        uint32_t rva, uint32_t& fileOff) {
    uint16_t numSections = 0;
    uint16_t optSize = 0;
    if (!read_u16(data.data(), data.size(), ntOff + 6, numSections)) return false;
    if (!read_u16(data.data(), data.size(), ntOff + 20, optSize)) return false;
    const size_t secOff = static_cast<size_t>(ntOff) + 24 + optSize;
    for (uint16_t i = 0; i < numSections; ++i) {
        const size_t cur = secOff + static_cast<size_t>(i) * 40;
        uint32_t vsize = 0, vaddr = 0, rawSize = 0, rawPtr = 0;
        if (!read_u32(data.data(), data.size(), cur + 8, vsize) ||
            !read_u32(data.data(), data.size(), cur + 12, vaddr) ||
            !read_u32(data.data(), data.size(), cur + 16, rawSize) ||
            !read_u32(data.data(), data.size(), cur + 20, rawPtr)) {
            return false;
        }
        const uint32_t span = std::max(vsize, rawSize);
        if (rva >= vaddr && rva < vaddr + span) {
            fileOff = rawPtr + (rva - vaddr);
            return true;
        }
    }
    return false;
}

void parse_exports_local(const std::vector<uint8_t>& data, uint32_t ntOff, PeSummary& pe) {
    if (pe.exportRva == 0 || pe.exportSize == 0) return;
    uint32_t expOff = 0;
    if (!rva_to_file_offset(data, ntOff, pe.exportRva, expOff)) return;
    if (expOff + 40 > data.size()) return;

    uint32_t ordinalBase = 0, numFunctions = 0, numNames = 0;
    uint32_t addrFunctions = 0, addrNames = 0, addrOrdinals = 0;
    read_u32(data.data(), data.size(), expOff + 16, ordinalBase);
    read_u32(data.data(), data.size(), expOff + 20, numFunctions);
    read_u32(data.data(), data.size(), expOff + 24, numNames);
    read_u32(data.data(), data.size(), expOff + 28, addrFunctions);
    read_u32(data.data(), data.size(), expOff + 32, addrNames);
    read_u32(data.data(), data.size(), expOff + 36, addrOrdinals);

    if (numFunctions > 4096 || numNames > 4096) return;
    uint32_t funcsOff = 0;
    if (numFunctions == 0 || !rva_to_file_offset(data, ntOff, addrFunctions, funcsOff)) return;

    std::vector<std::string> names(numFunctions);
    uint32_t namesOff = 0, ordsOff = 0;
    if (numNames > 0 &&
        rva_to_file_offset(data, ntOff, addrNames, namesOff) &&
        rva_to_file_offset(data, ntOff, addrOrdinals, ordsOff)) {
        for (uint32_t i = 0; i < numNames; ++i) {
            uint32_t nameRva = 0;
            uint16_t ordIndex = 0;
            if (!read_u32(data.data(), data.size(), namesOff + i * 4, nameRva)) continue;
            if (!read_u16(data.data(), data.size(), ordsOff + i * 2, ordIndex)) continue;
            if (ordIndex >= numFunctions) continue;
            uint32_t nameOff = 0;
            if (!rva_to_file_offset(data, ntOff, nameRva, nameOff) || nameOff >= data.size()) continue;
            std::string nm;
            for (size_t k = 0; k < kMaxExportName && nameOff + k < data.size(); ++k) {
                char c = static_cast<char>(data[nameOff + k]);
                if (c == 0) break;
                nm.push_back(c);
            }
            names[ordIndex] = nm;
        }
    }
    for (uint32_t i = 0; i < numFunctions; ++i) {
        uint32_t funcRva = 0;
        if (!read_u32(data.data(), data.size(), funcsOff + i * 4, funcRva)) continue;
        if (funcRva == 0) continue; // unassigned ordinal slot
        if (pe.exports.size() >= kMaxExportsToPrint) break;
        ExportEntry e;
        e.ordinal = ordinalBase + i;
        e.rva = funcRva;
        e.name = names[i];
        pe.exports.push_back(std::move(e));
    }
}

bool analyze_file(const std::string& path, PeSummary& pe) {
    std::vector<uint8_t> data;
    if (!read_file_bytes(path, data)) return false;
    if (data.size() < 0x40 || data[0] != 'M' || data[1] != 'Z') return false;
    uint32_t ntOff = 0;
    if (!read_u32(data.data(), data.size(), 0x3C, ntOff)) return false;
    if (static_cast<size_t>(ntOff) + 24 > data.size()) return false;
    if (std::memcmp(data.data() + ntOff, "PE\0\0", 4) != 0) return false;

    read_u16(data.data(), data.size(), ntOff + 4, pe.machine);
    uint16_t optSize = 0;
    read_u16(data.data(), data.size(), ntOff + 20, optSize);
    const size_t optOff = static_cast<size_t>(ntOff) + 24;
    uint16_t magic = 0;
    if (!read_u16(data.data(), data.size(), optOff, magic)) return false;
    if (magic != 0x10B) {
        // This probe targets the 32-bit x3.xem module.
        std::fprintf(stderr, "[-] unsupported optional-header magic 0x%04X (expected PE32 0x10B)\n", magic);
        return false;
    }
    read_u32(data.data(), data.size(), optOff + 28, pe.imageBase);
    read_u32(data.data(), data.size(), optOff + 56, pe.sizeOfImage);
    read_u32(data.data(), data.size(), optOff + 96, pe.exportRva);
    read_u32(data.data(), data.size(), optOff + 100, pe.exportSize);
    pe.ok = true;
    parse_exports_local(data, ntOff, pe);
    (void)optSize;
    return true;
}

// ---------------------------------------------------------------------------
// Read-only remote process inspection
// ---------------------------------------------------------------------------

bool read_remote(HANDLE process, uint64_t addr, void* buf, size_t size) {
    SIZE_T got = 0;
    if (size == 0) return true;
    return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(addr)),
                             buf, size, &got) != FALSE && got == size;
}

std::wstring module_name_to_wide(const std::string& name) {
    std::wstring w;
    w.reserve(name.size());
    for (unsigned char c : name) w.push_back(static_cast<wchar_t>(c));
    return w;
}

bool find_module(DWORD pid, const std::string& wanted, MODULEENTRY32W& out) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    const std::wstring want = module_name_to_wide(lower_ascii(wanted));
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            std::wstring cur = me.szModule;
            std::transform(cur.begin(), cur.end(), cur.begin(),
                           [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
            if (cur == want) {
                out = me;
                found = true;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

bool resolve_pid(const std::string& arg, DWORD& pidOut) {
    if (!arg.empty() && std::all_of(arg.begin(), arg.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
        pidOut = static_cast<DWORD>(std::strtoul(arg.c_str(), nullptr, 10));
        return pidOut != 0;
    }
    std::string wanted = lower_ascii(arg);
    if (wanted.size() < 4 || wanted.substr(wanted.size() - 4) != ".exe") wanted += ".exe";
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32FirstW(snap, &pe)) {
        do {
            std::wstring cur = pe.szExeFile;
            std::transform(cur.begin(), cur.end(), cur.begin(),
                           [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
            if (cur == module_name_to_wide(wanted)) {
                pidOut = pe.th32ProcessID;
                found = true;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

void parse_exports_remote(HANDLE process, uint64_t base, PeSummary& pe) {
    if (pe.exportRva == 0 || pe.exportSize == 0) return;
    IMAGE_EXPORT_DIRECTORY exp{};
    if (!read_remote(process, base + pe.exportRva, &exp, sizeof(exp))) return;
    if (exp.NumberOfFunctions > 4096 || exp.NumberOfNames > 4096) return;
    std::vector<std::string> names(exp.NumberOfFunctions);
    for (DWORD i = 0; i < exp.NumberOfNames; ++i) {
        DWORD nameRva = 0;
        WORD ordIndex = 0;
        if (!read_remote(process, base + exp.AddressOfNames + i * 4, &nameRva, 4)) continue;
        if (!read_remote(process, base + exp.AddressOfNameOrdinals + i * 2, &ordIndex, 2)) continue;
        if (ordIndex >= exp.NumberOfFunctions) continue;
        char nm[kMaxExportName + 1] = {};
        if (!read_remote(process, base + nameRva, nm, kMaxExportName)) continue;
        nm[kMaxExportName] = 0;
        names[ordIndex] = nm;
    }
    for (size_t i = 0; i < exp.NumberOfFunctions; ++i) {
        DWORD funcRva = 0;
        if (!read_remote(process, base + exp.AddressOfFunctions + i * 4, &funcRva, 4)) continue;
        if (funcRva == 0) continue; // unassigned ordinal slot
        if (pe.exports.size() >= kMaxExportsToPrint) break;
        ExportEntry e;
        e.ordinal = exp.Base + static_cast<uint32_t>(i);
        e.rva = funcRva;
        e.name = names[i];
        pe.exports.push_back(std::move(e));
    }
}

const char* state_name(DWORD state) {
    switch (state) {
        case MEM_COMMIT: return "MEM_COMMIT";
        case MEM_RESERVE: return "MEM_RESERVE";
        case MEM_FREE: return "MEM_FREE";
        default: return "?";
    }
}

std::string protect_name(DWORD protect) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(protect));
    return buf;
}

void print_exports(const PeSummary& pe) {
    std::printf("    exports: %zu\n", pe.exports.size());
    for (const auto& e : pe.exports) {
        if (!e.name.empty()) {
            std::printf("      ord=%u rva=0x%08X name=%s\n", e.ordinal, e.rva, e.name.c_str());
        } else {
            std::printf("      ord=%u rva=0x%08X name=<ordinal-only>\n", e.ordinal, e.rva);
        }
    }
}

bool inspect_process(const std::string& target) {
    DWORD pid = 0;
    if (!resolve_pid(target, pid)) {
        std::fprintf(stderr, "[-] process not found: %s\n", target.c_str());
        return false;
    }
    HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (process == nullptr) {
        process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    }
    if (process == nullptr) {
        std::fprintf(stderr, "[-] OpenProcess(pid=%lu) failed: %lu\n",
                     static_cast<unsigned long>(pid), static_cast<unsigned long>(GetLastError()));
        return false;
    }

    MODULEENTRY32W me{};
    if (!find_module(pid, "x3.xem", me)) {
        std::fprintf(stderr, "[-] x3.xem is not loaded in pid=%lu (is the game running?)\n",
                     static_cast<unsigned long>(pid));
        CloseHandle(process);
        return false;
    }

    const uint64_t base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(me.modBaseAddr));
    std::printf("[+] process: %ls (pid=%lu)\n", me.szModule, static_cast<unsigned long>(pid));
    std::printf("[+] module:  x3.xem base=0x%08llX size=0x%08lX\n",
                static_cast<unsigned long long>(base), static_cast<unsigned long>(me.modBaseSize));
    std::printf("    mode:    READ-ONLY (VM_READ + QUERY; no writes, no code execution)\n");

    PeSummary pe;
    uint8_t dos[0x40] = {};
    if (read_remote(process, base, dos, sizeof(dos)) && dos[0] == 'M' && dos[1] == 'Z') {
        uint32_t ntOff = 0;
        std::memcpy(&ntOff, dos + 0x3C, 4);
        uint8_t nt[0x180] = {};
        if (read_remote(process, base + ntOff, nt, sizeof(nt)) && std::memcmp(nt, "PE\0\0", 4) == 0) {
            uint16_t magic = 0;
            uint16_t machine = 0;
            std::memcpy(&machine, nt + 4, 2);
            std::memcpy(&magic, nt + 24, 2);
            pe.machine = machine;
            if (magic == 0x10B) {
                std::memcpy(&pe.imageBase, nt + 24 + 28, 4);
                std::memcpy(&pe.sizeOfImage, nt + 24 + 56, 4);
                std::memcpy(&pe.exportRva, nt + 24 + 96, 4);
                std::memcpy(&pe.exportSize, nt + 24 + 96 + 4, 4);
                pe.ok = true;
                parse_exports_remote(process, base, pe);
            }
        }
    }
    if (pe.ok) {
        std::printf("    PE:      machine=0x%04X imageBase=0x%08X sizeOfImage=0x%08X\n",
                    pe.machine, pe.imageBase, pe.sizeOfImage);
        print_exports(pe);
    } else {
        std::printf("    PE:      header not readable / not PE32\n");
    }

    const uint64_t slotAddr = base + kX3SystemSlotRva;
    uint32_t slotValue = 0;
    if (read_remote(process, slotAddr, &slotValue, sizeof(slotValue))) {
        std::printf("[+] XXbSystem slot @ x3.xem+0x%X (0x%08llX): raw=0x%08X\n",
                    kX3SystemSlotRva, static_cast<unsigned long long>(slotAddr), slotValue);
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(slotAddr)),
                           &mbi, sizeof(mbi)) != 0) {
            std::printf("    slot page: state=%s protect=%s type=0x%lX\n",
                        state_name(mbi.State), protect_name(mbi.Protect).c_str(),
                        static_cast<unsigned long>(mbi.Type));
        }
        if (slotValue != 0) {
            MEMORY_BASIC_INFORMATION targetMbi{};
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(slotValue)),
                               &targetMbi, sizeof(targetMbi)) != 0) {
                std::printf("    target pointer: readable mapping state=%s protect=%s region=0x%llX\n",
                            state_name(targetMbi.State), protect_name(targetMbi.Protect).c_str(),
                            static_cast<unsigned long long>(targetMbi.RegionSize));
            } else {
                std::printf("    target pointer: not mapped/readable\n");
            }
            std::printf("[*] Observation: the X3 attestation dispatch state is ordinary\n"
                        "    user-mode process memory readable by a same-user process.\n");
        } else {
            std::printf("[-] XXbSystem slot is zero (X3 not initialized yet, or version/offset mismatch)\n");
        }
    } else {
        std::printf("[-] could not read XXbSystem slot at 0x%08llX (version/offset mismatch?)\n",
                    static_cast<unsigned long long>(slotAddr));
    }
    std::printf("[*] No memory was modified; no API-6 call or signing was performed.\n");
    CloseHandle(process);
    return true;
}

void usage(const char* argv0) {
    std::printf(
        "x3_readonly_probe - non-weaponized, read-only X3 attestation exposure probe\n"
        "\n"
        "Usage:\n"
        "  %s --file <path-to-x3.xem>\n"
        "      Static PE inspection only (does not load or execute x3.xem).\n"
        "  %s --process <exe-name|pid>\n"
        "      Read-only inspection of a running process with x3.xem loaded.\n"
        "      (read/query access only: PROCESS_VM_READ + QUERY rights)\n"
        "\n"
        "This tool never writes process memory, injects code, calls API-6,\n"
        "generates A0 answers, or contacts any game server.\n",
        argv0, argv0);
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        usage(argv[0]);
        return 1;
    }
    const std::string mode = argv[1];
    const std::string arg = argv[2];
    if (mode == "--file") {
        PeSummary pe;
        if (!analyze_file(arg, pe)) {
            std::fprintf(stderr, "[-] failed to parse PE file: %s\n", arg.c_str());
            return 1;
        }
        std::printf("[+] static PE inspection (read-only, no execution)\n");
        std::printf("    file: %s\n", arg.c_str());
        std::printf("    machine=0x%04X imageBase=0x%08X sizeOfImage=0x%08X\n",
                    pe.machine, pe.imageBase, pe.sizeOfImage);
        print_exports(pe);
        std::printf("[*] x3.xem is a standard user-mode PE module with ordinal exports.\n");
        return 0;
    }
    if (mode == "--process") {
        return inspect_process(arg) ? 0 : 1;
    }
    usage(argv[0]);
    return 1;
}
