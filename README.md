# XIGNCODE3 Client Attestation PoC

A read-only proof-of-concept and technical note on the client-side `0xA0`
attestation used by Knight Online's X3 (XIGNCODE3) anti-cheat, and why it is
not a security boundary.

**Scope.** This repository contains a read-only inspection probe and this
document. It does **not** contain a cheat, bot, signing oracle, memory patcher,
injector, network code, a build guide, or steps to reproduce the bypass. The
probe never writes process memory, calls the anti-cheat, generates answers, or
contacts a server.

## Summary

| | |
|---|---|
| **Class** | CWE-602: client-side enforcement of server-side security |
| **Component** | X3 anti-cheat (`x3.xem` and its nested modules), attestation provider |
| **Finding** | The provider runs in ordinary user-mode memory. A separate process running as the same Windows user can obtain valid answers from it without the real game client. |
| **Impact** | A non-genuine client can pass the anti-cheat check, weakening anti-bot and anti-cheat enforcement |
| **Not affected** | Other players' accounts and data, the game server itself |
| **Evidence** | Read-only probe (this repo) for the precondition; the end-to-end result was validated by the author in a single controlled test and is not reproducible from this repo by design (see [Evidence ladder](#evidence-ladder)) |

## How it works

### The `0xA0` exchange

```text
server -> client:  0xA0 | u16 length=512 | 512-byte challenge
client -> server:  0xA0 | u16 length=512 | 512-byte answer
```

After the client enters the world, the server sends challenges periodically.
The client hands each one to the anti-cheat's provider and returns the answer.
Answers are bound to the session: one captured in an earlier session is not
accepted later.

### Where the answer is computed

```text
        game server
            |
            |  0xA0 challenge
            v
+-------------------------------------------+
|  user's PC, user's Windows account        |
|                                           |
|   game client process                     |
|      +-- x3.xem (anti-cheat host module)  |
|            +-- nested anti-cheat modules  |
|                  +-- attestation provider |
+-------------------------------------------+
            |
            |  0xA0 answer
            v
        game server
```

| Component | Role |
|---|---|
| Game client | Owns the game connection and hosts the anti-cheat |
| `x3.xem` | Anti-cheat host module; loads and dispatches to the inner modules |
| Nested modules | Private in-memory modules holding the anti-cheat logic, including the provider |
| Attestation provider | Turns a server challenge into the expected answer |
| Kernel driver | Part of the wider anti-cheat defense; outside the scope of this note |

Everything inside the box runs in user-mode memory that belongs to the player.
The server sees only the answer.

### What the server sees

```text
Genuine client                         Non-genuine client
--------------                         ------------------
server sends 0xA0 challenge            server sends 0xA0 challenge
        |                                      |
game client receives it                some other program receives it
        |                                      |
vendor's provider computes answer      vendor's provider computes answer
        |                                      |
0xA0 answer goes back                  0xA0 answer goes back
        |                                      |
server: answer valid                   server: answer valid
```

The middle step is the same vendor code in both columns. The only difference
is who asked it, and that is exactly what the server cannot observe. A valid
answer proves only that *something running as this user reached the
provider*, not that the genuine game client did.

An analogy: a bouncer asks each guest to stamp their own hand with a stamp the
guest brought from home. The stamp is real, so the check passes, but it says
nothing about who is holding it.

### Threat model

| | |
|---|---|
| **Who** | A player with a normal Windows account on their own PC |
| **Has** | The legitimately installed game and anti-cheat files; a valid game account |
| **Needs** | No administrator rights, no kernel access, no server-side access |
| **Can do** | Obtain valid attestation answers without running the real game client |
| **Cannot do** | Read or change other players' data, attack the server, forge answers for someone else's session |

## Technical observations

Facts anyone can check against the shipped `x3.xem` (SHA-256
`b78ed465e781e682c3a451076973dc57c84bedb8074f351dd5bc9b428b040984`) with the
probe or any PE viewer:

| Observation | Value in the analysed build |
|---|---|
| File format | PE32 (x86), 3,616,368 bytes |
| Export table | 99 slots, no names, 5 populated: ordinals `1`, `2`, `3`, `4`, `99` |
| Sections | `.text`, `.rdata`, `.data`, `.rsrc`, `.reloc`, `.vlizer` |
| `.vlizer` section | Readable, writable and executable; about 0x95000 bytes on disk, 0x25C000 in memory |
| Embedded libraries | mbedTLS strings present in the image |

What these tell a reader:

- **The module is packed/virtualized.** A writable, executable section that
  grows about fourfold when loaded is code unpacked or interpreted at run
  time. Static disassembly of the file shows little of the real logic.
- **The API surface is hidden behind ordinals.** With no export names, callers
  reach functionality through a numeric dispatch entry. The provider is not
  among the exports at all.
- **The module carries its own crypto/TLS stack.** It does not rely on the game
  client for network or cryptographic primitives.

Static imports (the module is packed, so more may be resolved at run time):

| Library | Imports | Area |
|---|---:|---|
| `KERNEL32.dll` | 201 | Process, memory, file, threading |
| `ADVAPI32.dll` | 51 | Registry, services, security tokens, CryptoAPI |
| `WS2_32.dll` | 39 | Sockets |
| `USER32.dll` | 24 | Windows and messages |
| `WLDAP32.dll` | 17 | LDAP client |
| `SETUPAPI.dll` | 12 | Device enumeration |
| `OLEAUT32.dll` | 8 | COM automation types |
| `SHELL32.dll` | 6 | Shell paths |
| `IPHLPAPI.DLL`, `RPCRT4.dll`, `GDI32.dll`, `ole32.dll` | 1 each | Network info, UUIDs, graphics, COM |

From the author's research (not reproducible here): the 512-byte answer is a
short structured header (format, length, type, a session-bound value) followed
by an opaque payload.

None of this protection changes the conclusion. Packing makes the module hard
to *read*; it does not stop a same-user process from *using* it.

## The probe

### Build

```powershell
cmake -S . -B build -A Win32
cmake --build build --config Release
```

or:

```powershell
cl /std:c++17 /O2 /EHsc .\src\x3_readonly_probe.cpp /Fe:x3_readonly_probe.exe
```

### Static inspection (does not load or execute the module)

```powershell
.\x3_readonly_probe.exe --file "C:\NTTGame\KnightOnlineEn\XIGNCODE\x3.xem"
```

Actual output against the build above:

```text
[+] static PE inspection (read-only, no execution)
    file: C:\NTTGame\KnightOnlineEn\XIGNCODE\x3.xem
    machine=0x014C imageBase=0x10000000 sizeOfImage=0x0053D000
    exports: 5
      ord=1 rva=0x00001540 name=<ordinal-only>
      ord=2 rva=0x00001060 name=<ordinal-only>
      ord=3 rva=0x00001070 name=<ordinal-only>
      ord=4 rva=0x00001600 name=<ordinal-only>
      ord=99 rva=0x002A9058 name=<ordinal-only>
[*] x3.xem is a standard user-mode PE module with ordinal exports.
```

### Read-only inspection of a running process

Start the game, wait until it finishes loading, then run:

```powershell
.\x3_readonly_probe.exe --process KnightOnLine.exe
# or by PID:
.\x3_readonly_probe.exe --process 1234
```

Illustrative output (addresses vary per run):

```text
[+] process: KnightOnLine.exe (pid=1234)
[+] module:  x3.xem base=0x5DE60000 size=0x0053D000
    mode:    READ-ONLY (VM_READ + QUERY; no writes, no code execution)
    PE:      machine=0x014C imageBase=0x10000000 sizeOfImage=0x0053D000
    exports: 5
      ord=1 rva=0x... name=<ordinal-only>
      ...
[+] XXbSystem slot @ x3.xem+0x2A904C (0x5DE6904C): raw=0x...
    slot page: state=MEM_COMMIT protect=0x00000004 type=0x20000
    target pointer: readable mapping state=MEM_COMMIT protect=0x00000004 ...
[*] Observation: the X3 attestation dispatch state is ordinary
    user-mode process memory readable by a same-user process.
[*] No memory was modified; no API-6 call or signing was performed.
```

The probe opens the target with read/query rights only (`PROCESS_VM_READ` plus
`PROCESS_QUERY_INFORMATION`, falling back to
`PROCESS_QUERY_LIMITED_INFORMATION`). If X3 has not finished initializing, the
slot reads as zero. The `0x2A904C` offset is specific to the build above; on
another build the probe reports a mismatch instead of assuming a layout.

What it shows is the *precondition* of the finding: the anti-cheat's dispatch
state is plain user-mode memory visible to a same-user process. It does not
perform the attestation itself.

## Check it yourself

The claims that can be checked from this repository are deliberately small:

| Claim | How to check |
|---|---|
| The analysed module is a PE32 image with five populated ordinal exports | Compare the SHA-256 first, then run `x3_readonly_probe.exe --file ...` or open the file in any PE viewer |
| The export surface has no names | Inspect exports with `dumpbin /exports` or a PE viewer; populated ordinals have no names |
| The probe only reads | Review `src/x3_readonly_probe.cpp`: it uses `OpenProcess` with read/query rights, `ReadProcessMemory`, `VirtualQueryEx`, and Toolhelp snapshots; there are no write, injection, or networking calls |
| The dispatch slot is readable user-mode memory | With the game running, run `x3_readonly_probe.exe --process KnightOnLine.exe` and inspect the reported slot value, page state, and protection |
| The offset is build-specific | Run the probe against a different `x3.xem` build or after a game update; it reports a mismatch or zero slot instead of assuming success |

Useful checks:

```powershell
Get-FileHash "C:\NTTGame\KnightOnlineEn\XIGNCODE\x3.xem" -Algorithm SHA256
Select-String -Path .\src\x3_readonly_probe.cpp -Pattern 'WriteProcessMemory\(|VirtualProtectEx\(|CreateRemoteThread\(|WinHttp|WinInet'
```

The hash should match the value above (hex case is irrelevant), and the source
search should print nothing.

## Evidence ladder

It helps to separate what this repository proves from what was observed in a
private lab:

| Level | Claim | Where evidenced | Reproducible from this repo? |
|---|---|---|---|
| 1 | `x3.xem` is a packed PE32 module with ordinal-only exports | Static probe output / PE headers | Yes |
| 2 | The X3 dispatch state is ordinary readable user-mode memory in the game process | `--process` probe | Yes, with the game installed and running |
| 3 | The provider can be reached from a separate same-user process and returns valid answers | Private lab harness and logs | No — withheld by design |
| 4 | A live server accepted six consecutive `0xA0` rounds over ~407 s | Single controlled live test | No — withheld by design |
| 5 | A universal, version-independent bypass for all servers/builds | Not claimed | — |

A common mistake is to read Level 2 and assume Levels 3 or 4 have been shown
by the probe alone. The probe demonstrates the precondition; the higher levels
are stated as author observations with explicit limitations.

## Research hints for reviewers

These are clues for thinking about the problem and testing claims — not a
build guide. They intentionally stop short of a procedure.

### Reading the module

- Start from the PE headers and imports before reading code. Section names,
  section permissions, and the import mix describe the kind of component it
  is; the oversized writable+executable section tells you that static code is
  only part of the story.
- Distinguish the host/loader module from the code that actually performs
  attestation. The exported surface is small and ordinal-only; the provider is
  reached through inner modules rather than a named export.
- Treat version-specific values (hashes, offsets, section sizes) as anchors
  for one build, not universal constants. Re-derive them after an update.
- Negative observations are informative too: the absence of graphics APIs in
  the import surface, alongside hardware/network/registry enumeration, narrows
  down how the module builds its environment.

### Reasoning about the trust boundary

- Ask where the secret or decision lives. If the answer is computed inside the
  player's process, ask what the server can observe about *who* invoked it.
- Separate "the code is hard to read" from "the code is hard to use by a
  same-user process". Packing raises analysis cost, not the trust boundary.
- Ask what a valid answer actually proves. Session binding proves freshness;
  it does not prove the caller is the genuine UI client if another process can
  drive the same provider in the same session.
- Consider the cost of reproduction: a finding is stronger when independent
  reviewers can reproduce it from clear evidence, not just a screenshot.

### What would strengthen a lab result

- Repeat the validation across several independent sessions and report every
  failure, timeout, or rejected round.
- Include negative controls: stale answers, wrong session state, provider
  before readiness, and a build with a changed layout.
- Record the module hash, OS build, timing, and environment for each run; keep
  raw logs private and sanitized.
- Have a second researcher repeat the work from notes under a coordinated
  disclosure arrangement.

### What this repository deliberately does not contain

- Environment spoofing or host-contract setup
- Lifecycle call order and initialization recipes
- Provider invocation or callback-handling code
- Memory writing, patching, hooking, or injection
- Answer construction, key material, or network replay steps

## Recommendations for the vendor

1. Do not treat client-side process integrity as the security boundary. Bind
   attestation to server-verifiable state: single-use challenges, short TTLs,
   session/account/device binding.
2. Use hardware- or OS-backed attestation where feasible.
3. Add server-side behavioral telemetry and rate limits; timing and behavior
   that deviate from the genuine client are detectable.
4. Keep anti-tamper checks as defense in depth, not as the only gate.

## Limitations

- The cryptographic construction of the answer was not reverse engineered in
  this public work.
- The end-to-end validation was a single controlled test by the author, not a
  claim of stability or universal acceptance.
- Everything here is specific to the build above and may change.

## Disclosure

- The anti-cheat vendor (Wellbia, XIGNCODE3) was notified by email before this
  repository was published.
- No response had been received as of 2026-12-20.
- Operational details and the research harness remain withheld regardless of
  the vendor's response.

Published for defensive security research and education. Use only on systems
and accounts you own or are authorized to test. Do not use this material to
cheat, run bots, or harm other players.

## Glossary

- **`0xA0`** — the game-server attestation challenge/answer packet.
- **X3 / XIGNCODE3** — the anti-cheat product shipped with the game.
- **Attestation** — a proof that a particular piece of software is running.
- **Provider** — the in-process component that computes the answer.
- **Trust boundary** — the line past which one side can no longer verify what
  the other side is doing.
- **CWE-602** — security checks enforced on the client instead of the server.

## Repository layout

```text
.
├── README.md                    # This document
├── CMakeLists.txt               # Probe build (no external deps)
├── .gitignore
└── src/
    └── x3_readonly_probe.cpp    # Read-only PE/memory inspection probe
```
