// Minimal Win32 shim so Process-Dump's PE parser (pd/pe_header.cpp and helpers) builds on Linux
// for fuzzing. Types keep their Windows widths (DWORD/LONG are 32-bit). Live-process and NT file
// APIs are stubs that fail: on Linux there is no process to read, and the file-based PE path
// (file_stream over fopen) does not use them.
#pragma once
#ifndef PD_LINUX_WINDOWS_SHIM_H
#define PD_LINUX_WINDOWS_SHIM_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wchar.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fnmatch.h>

#ifdef __cplusplus
namespace std { namespace tr1 {} }
// windows.h defines min/max as macros (the code relies on them, e.g. min(WORD, int), and writes
// (std::min)(...) where it means the template). Pull in every standard header the project uses first,
// so the macros cannot break them.
#ifdef __cplusplus
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <queue>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <map>
#include <sstream>
#include <fstream>
#endif
#ifdef __cplusplus
namespace std { namespace tr1 { using std::regex; using std::regex_error; using std::smatch; using std::cmatch; } }
#endif
#ifndef NOMINMAX
#ifndef min
#define min(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef max
#define max(a, b) (((a) > (b)) ? (a) : (b))
#endif
#endif

#endif

#define __int64 long long
#define __int32 int
#define __int16 short
#define __int8 char
#define WINAPI
#define APIENTRY
#define CALLBACK
#define NTAPI
#define __stdcall
#define __cdecl
#define __forceinline inline
#define UNREFERENCED_PARAMETER(x) ((void)(x))

// On Windows DWORD (unsigned long) is a distinct type from unsigned __int32 (unsigned int), and the
// code overloads on both (pd/utils.h read_memory). char32_t is the one 32-bit unsigned builtin type
// distinct from unsigned int, so it keeps both the Windows width and the overload set.
#ifdef __cplusplus
typedef char32_t DWORD, *PDWORD, *LPDWORD;
#else
typedef uint32_t DWORD, *PDWORD, *LPDWORD;
// windows.h defines min/max as macros (the code relies on them, e.g. min(WORD, int), and writes
// (std::min)(...) where it means the template). Pull in every standard header the project uses first,
// so the macros cannot break them.
#ifdef __cplusplus
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <queue>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <map>
#include <sstream>
#include <fstream>
#endif
#ifdef __cplusplus
namespace std { namespace tr1 { using std::regex; using std::regex_error; using std::smatch; using std::cmatch; } }
#endif
#ifndef NOMINMAX
#ifndef min
#define min(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef max
#define max(a, b) (((a) > (b)) ? (a) : (b))
#endif
#endif

#endif
typedef int32_t LONG, *PLONG;
typedef uint32_t ULONG, *PULONG;
typedef int BOOL, *PBOOL, *LPBOOL;
typedef unsigned char BYTE, *PBYTE, *LPBYTE, UCHAR, BOOLEAN;
typedef uint16_t WORD, *PWORD, USHORT;
typedef int16_t SHORT;
typedef unsigned int UINT;
typedef int INT;
typedef int32_t INT32, *PINT32;
typedef char CHAR, *LPSTR, *PSTR;
typedef const char *LPCSTR, *PCSTR;
typedef wchar_t WCHAR, *LPWSTR, *PWSTR;
typedef const wchar_t *LPCWSTR, *PCWSTR;
typedef WCHAR TCHAR, *LPTSTR;
typedef const WCHAR *LPCTSTR;
typedef uint64_t ULONGLONG, DWORD64, ULONG64, *PULONGLONG;
typedef int64_t LONGLONG, LONG64;
typedef size_t SIZE_T, *PSIZE_T, ULONG_PTR, DWORD_PTR, UINT_PTR, *PULONG_PTR;
typedef ptrdiff_t LONG_PTR, INT_PTR, SSIZE_T;
typedef void VOID, *PVOID, *LPVOID, *HANDLE, *HMODULE, *HINSTANCE, *HLOCAL, *FARPROC;
typedef const void *LPCVOID;
typedef HANDLE *PHANDLE;
typedef LONG NTSTATUS;
typedef DWORD ACCESS_MASK;

// Windows is LLP64: long is 32-bit, and the code uses LONG_MAX as the limit of its `long` stream
// offsets (pe_header.cpp range checks). Keep the Windows value.
#undef LONG_MAX
#undef LONG_MIN
#define LONG_MAX 2147483647L
#define LONG_MIN (-LONG_MAX - 1L)

#define TRUE 1
#define FALSE 0
#define MAX_PATH 260
#define _MAX_PATH 260
#define _MAX_FNAME 256
#define _MAX_EXT 256
#define _MAX_DIR 256
#define _MAX_DRIVE 3
#define MAXDWORD 0xffffffffu
#define MAXWORD 0xffffu
#define MAXLONGLONG 0x7fffffffffffffffLL
#define _UI64_MAX 0xffffffffffffffffULL
#define _I64_MAX 0x7fffffffffffffffLL
#define _UI32_MAX 0xffffffffu
#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
#define _T(x) L##x
#define TEXT(x) L##x
#define _countof(a) (sizeof(a) / sizeof((a)[0]))
#define LOWORD(l) ((WORD)(((DWORD_PTR)(l)) & 0xffff))
#define HIWORD(l) ((WORD)((((DWORD_PTR)(l)) >> 16) & 0xffff))
#define FIELD_OFFSET(type, field) ((LONG)offsetof(type, field))

#define ERROR_SUCCESS 0
#define ERROR_FILE_NOT_FOUND 2
#define ERROR_ACCESS_DENIED 5
#define ERROR_INVALID_HANDLE 6
#define ERROR_BAD_LENGTH 24
#define ERROR_INVALID_PARAMETER 87
#define ERROR_INVALID_NAME 123
#define ERROR_MOD_NOT_FOUND 126
#define ERROR_NO_MORE_FILES 18
#define ERROR_PARTIAL_COPY 299
#define ERROR_PATH_NOT_FOUND 3
#define ERROR_NOT_ENOUGH_MEMORY 8
#define ERROR_FILE_EXISTS 80
#define ERROR_ALREADY_EXISTS 183

// ---- PE structures (winnt.h layout) ----
#pragma pack(push, 4)
#define IMAGE_DOS_SIGNATURE 0x5A4D
#define IMAGE_NT_SIGNATURE 0x00004550
#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES 16
#define IMAGE_SIZEOF_SHORT_NAME 8
#define IMAGE_SIZEOF_SECTION_HEADER 40
#define IMAGE_NT_OPTIONAL_HDR32_MAGIC 0x10b
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC 0x20b

typedef struct _IMAGE_DOS_HEADER {
	WORD e_magic, e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc, e_ss, e_sp, e_csum, e_ip, e_cs,
		e_lfarlc, e_ovno, e_res[4], e_oemid, e_oeminfo, e_res2[10];
	LONG e_lfanew;
} IMAGE_DOS_HEADER, *PIMAGE_DOS_HEADER;

typedef struct _IMAGE_FILE_HEADER {
	WORD Machine;
	WORD NumberOfSections;
	DWORD TimeDateStamp;
	DWORD PointerToSymbolTable;
	DWORD NumberOfSymbols;
	WORD SizeOfOptionalHeader;
	WORD Characteristics;
} IMAGE_FILE_HEADER, *PIMAGE_FILE_HEADER;

typedef struct _IMAGE_DATA_DIRECTORY {
	DWORD VirtualAddress;
	DWORD Size;
} IMAGE_DATA_DIRECTORY, *PIMAGE_DATA_DIRECTORY;

typedef struct _IMAGE_OPTIONAL_HEADER {
	WORD Magic;
	BYTE MajorLinkerVersion, MinorLinkerVersion;
	DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, AddressOfEntryPoint, BaseOfCode, BaseOfData;
	DWORD ImageBase, SectionAlignment, FileAlignment;
	WORD MajorOperatingSystemVersion, MinorOperatingSystemVersion, MajorImageVersion, MinorImageVersion,
		MajorSubsystemVersion, MinorSubsystemVersion;
	DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum;
	WORD Subsystem, DllCharacteristics;
	DWORD SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit, LoaderFlags, NumberOfRvaAndSizes;
	IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} IMAGE_OPTIONAL_HEADER32, *PIMAGE_OPTIONAL_HEADER32;

typedef struct _IMAGE_OPTIONAL_HEADER64 {
	WORD Magic;
	BYTE MajorLinkerVersion, MinorLinkerVersion;
	DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, AddressOfEntryPoint, BaseOfCode;
	ULONGLONG ImageBase;
	DWORD SectionAlignment, FileAlignment;
	WORD MajorOperatingSystemVersion, MinorOperatingSystemVersion, MajorImageVersion, MinorImageVersion,
		MajorSubsystemVersion, MinorSubsystemVersion;
	DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum;
	WORD Subsystem, DllCharacteristics;
	ULONGLONG SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
	DWORD LoaderFlags, NumberOfRvaAndSizes;
	IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} IMAGE_OPTIONAL_HEADER64, *PIMAGE_OPTIONAL_HEADER64;

typedef struct _IMAGE_NT_HEADERS64 {
	DWORD Signature;
	IMAGE_FILE_HEADER FileHeader;
	IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} IMAGE_NT_HEADERS64, *PIMAGE_NT_HEADERS64;

typedef struct _IMAGE_NT_HEADERS {
	DWORD Signature;
	IMAGE_FILE_HEADER FileHeader;
	IMAGE_OPTIONAL_HEADER32 OptionalHeader;
} IMAGE_NT_HEADERS32, *PIMAGE_NT_HEADERS32;
typedef IMAGE_NT_HEADERS32 IMAGE_NT_HEADERS;
typedef IMAGE_OPTIONAL_HEADER32 IMAGE_OPTIONAL_HEADER;

typedef struct _IMAGE_SECTION_HEADER {
	BYTE Name[IMAGE_SIZEOF_SHORT_NAME];
	union { DWORD PhysicalAddress; DWORD VirtualSize; } Misc;
	DWORD VirtualAddress, SizeOfRawData, PointerToRawData, PointerToRelocations, PointerToLinenumbers;
	WORD NumberOfRelocations, NumberOfLinenumbers;
	DWORD Characteristics;
} IMAGE_SECTION_HEADER, *PIMAGE_SECTION_HEADER;

typedef struct _IMAGE_EXPORT_DIRECTORY {
	DWORD Characteristics, TimeDateStamp;
	WORD MajorVersion, MinorVersion;
	DWORD Name, Base, NumberOfFunctions, NumberOfNames, AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals;
} IMAGE_EXPORT_DIRECTORY, *PIMAGE_EXPORT_DIRECTORY;

typedef struct _IMAGE_IMPORT_DESCRIPTOR {
	union { DWORD Characteristics; DWORD OriginalFirstThunk; };
	DWORD TimeDateStamp, ForwarderChain, Name, FirstThunk;
} IMAGE_IMPORT_DESCRIPTOR, *PIMAGE_IMPORT_DESCRIPTOR;

typedef struct _IMAGE_IMPORT_BY_NAME {
	WORD Hint;
	CHAR Name[1];
} IMAGE_IMPORT_BY_NAME, *PIMAGE_IMPORT_BY_NAME;

typedef struct _IMAGE_BASE_RELOCATION {
	DWORD VirtualAddress, SizeOfBlock;
} IMAGE_BASE_RELOCATION, *PIMAGE_BASE_RELOCATION;

typedef struct _IMAGE_DEBUG_DIRECTORY {
	DWORD Characteristics, TimeDateStamp;
	WORD MajorVersion, MinorVersion;
	DWORD Type, SizeOfData, AddressOfRawData, PointerToRawData;
} IMAGE_DEBUG_DIRECTORY, *PIMAGE_DEBUG_DIRECTORY;

typedef struct _IMAGE_RUNTIME_FUNCTION_ENTRY {
	DWORD BeginAddress, EndAddress;
	union { DWORD UnwindInfoAddress; DWORD UnwindData; };
} IMAGE_RUNTIME_FUNCTION_ENTRY, RUNTIME_FUNCTION, *PRUNTIME_FUNCTION;
#pragma pack(pop)

#pragma pack(push, 8)
typedef struct _IMAGE_THUNK_DATA64 {
	union { ULONGLONG ForwarderString, Function, Ordinal, AddressOfData; } u1;
} IMAGE_THUNK_DATA64, *PIMAGE_THUNK_DATA64;
#pragma pack(pop)
typedef struct _IMAGE_THUNK_DATA32 {
	union { DWORD ForwarderString, Function, Ordinal, AddressOfData; } u1;
} IMAGE_THUNK_DATA32, *PIMAGE_THUNK_DATA32;

typedef struct _IMAGE_LOAD_CONFIG_DIRECTORY32 {
	DWORD Size, TimeDateStamp;
	WORD MajorVersion, MinorVersion;
	DWORD GlobalFlagsClear, GlobalFlagsSet, CriticalSectionDefaultTimeout, DeCommitFreeBlockThreshold,
		DeCommitTotalFreeThreshold, LockPrefixTable, MaximumAllocationSize, VirtualMemoryThreshold,
		ProcessHeapFlags, ProcessAffinityMask;
	WORD CSDVersion, DependentLoadFlags;
	DWORD EditList, SecurityCookie, SEHandlerTable, SEHandlerCount;
} IMAGE_LOAD_CONFIG_DIRECTORY32, *PIMAGE_LOAD_CONFIG_DIRECTORY32;

#pragma pack(push, 4)
typedef struct _IMAGE_LOAD_CONFIG_DIRECTORY64 {
	DWORD Size, TimeDateStamp;
	WORD MajorVersion, MinorVersion;
	DWORD GlobalFlagsClear, GlobalFlagsSet, CriticalSectionDefaultTimeout;
	ULONGLONG DeCommitFreeBlockThreshold, DeCommitTotalFreeThreshold, LockPrefixTable, MaximumAllocationSize,
		VirtualMemoryThreshold, ProcessAffinityMask;
	DWORD ProcessHeapFlags;
	WORD CSDVersion, DependentLoadFlags;
	ULONGLONG EditList, SecurityCookie, SEHandlerTable, SEHandlerCount;
} IMAGE_LOAD_CONFIG_DIRECTORY64, *PIMAGE_LOAD_CONFIG_DIRECTORY64;
#pragma pack(pop)

#define IMAGE_DIRECTORY_ENTRY_EXPORT 0
#define IMAGE_DIRECTORY_ENTRY_IMPORT 1
#define IMAGE_DIRECTORY_ENTRY_RESOURCE 2
#define IMAGE_DIRECTORY_ENTRY_EXCEPTION 3
#define IMAGE_DIRECTORY_ENTRY_SECURITY 4
#define IMAGE_DIRECTORY_ENTRY_BASERELOC 5
#define IMAGE_DIRECTORY_ENTRY_DEBUG 6
#define IMAGE_DIRECTORY_ENTRY_ARCHITECTURE 7
#define IMAGE_DIRECTORY_ENTRY_GLOBALPTR 8
#define IMAGE_DIRECTORY_ENTRY_TLS 9
#define IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG 10
#define IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT 11
#define IMAGE_DIRECTORY_ENTRY_IAT 12
#define IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT 13
#define IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR 14

#define IMAGE_FILE_RELOCS_STRIPPED 0x0001
#define IMAGE_FILE_EXECUTABLE_IMAGE 0x0002
#define IMAGE_FILE_LARGE_ADDRESS_AWARE 0x0020
#define IMAGE_FILE_32BIT_MACHINE 0x0100
#define IMAGE_FILE_SYSTEM 0x1000
#define IMAGE_FILE_DLL 0x2000
#define IMAGE_FILE_MACHINE_I386 0x014c
#define IMAGE_FILE_MACHINE_AMD64 0x8664
#define IMAGE_FILE_MACHINE_IA64 0x0200

#define IMAGE_SUBSYSTEM_UNKNOWN 0
#define IMAGE_SUBSYSTEM_NATIVE 1
#define IMAGE_SUBSYSTEM_WINDOWS_GUI 2
#define IMAGE_SUBSYSTEM_WINDOWS_CUI 3

#define IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA 0x0020
#define IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE 0x0040
#define IMAGE_DLLCHARACTERISTICS_NX_COMPAT 0x0100
#define IMAGE_DLLCHARACTERISTICS_GUARD_CF 0x4000

#define IMAGE_SCN_CNT_CODE 0x00000020
#define IMAGE_SCN_CNT_INITIALIZED_DATA 0x00000040
#define IMAGE_SCN_CNT_UNINITIALIZED_DATA 0x00000080
#define IMAGE_SCN_MEM_DISCARDABLE 0x02000000
#define IMAGE_SCN_MEM_SHARED 0x10000000
#define IMAGE_SCN_MEM_EXECUTE 0x20000000
#define IMAGE_SCN_MEM_READ 0x40000000
#define IMAGE_SCN_MEM_WRITE 0x80000000

#define IMAGE_REL_BASED_ABSOLUTE 0
#define IMAGE_REL_BASED_HIGH 1
#define IMAGE_REL_BASED_LOW 2
#define IMAGE_REL_BASED_HIGHLOW 3
#define IMAGE_REL_BASED_HIGHADJ 4
#define IMAGE_REL_BASED_DIR64 10
#define IMAGE_DEBUG_TYPE_CODEVIEW 2

#define IMAGE_FIRST_SECTION(h) ((PIMAGE_SECTION_HEADER)((ULONG_PTR)(h) + offsetof(IMAGE_NT_HEADERS, OptionalHeader) + ((h))->FileHeader.SizeOfOptionalHeader))

// ---- memory / process ----
typedef struct _MEMORY_BASIC_INFORMATION {
	PVOID BaseAddress, AllocationBase;
	DWORD AllocationProtect;
	SIZE_T RegionSize;
	DWORD State, Protect, Type;
} MEMORY_BASIC_INFORMATION, *PMEMORY_BASIC_INFORMATION;

#define MEM_COMMIT 0x1000
#define MEM_RESERVE 0x2000
#define MEM_FREE 0x10000
#define MEM_IMAGE 0x1000000
#define MEM_MAPPED 0x40000
#define MEM_PRIVATE 0x20000
#define PAGE_NOACCESS 0x01
#define PAGE_READONLY 0x02
#define PAGE_READWRITE 0x04
#define PAGE_WRITECOPY 0x08
#define PAGE_EXECUTE 0x10
#define PAGE_EXECUTE_READ 0x20
#define PAGE_EXECUTE_READWRITE 0x40
#define PAGE_EXECUTE_WRITECOPY 0x80
#define PAGE_GUARD 0x100

#define PROCESS_QUERY_INFORMATION 0x0400
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#define PROCESS_VM_READ 0x0010
#define PROCESS_VM_OPERATION 0x0008
#define PROCESS_VM_WRITE 0x0020
#define PROCESS_CREATE_THREAD 0x0002
#define PROCESS_ALL_ACCESS 0x1fffff
#define SYNCHRONIZE 0x00100000
#define DELETE 0x00010000
#define GENERIC_READ 0x80000000
#define GENERIC_WRITE 0x40000000
#define STILL_ACTIVE 259
#define LIST_MODULES_ALL 0x03
#define CP_ACP 0
#define CP_OEMCP 1
#define CP_UTF8 65001
#define MB_ERR_INVALID_CHARS 0x8

static __thread DWORD pd_shim_last_error = 0;
static inline DWORD GetLastError(void) { return pd_shim_last_error; }
static inline void SetLastError(DWORD e) { pd_shim_last_error = e; }

static inline HANDLE OpenProcess(DWORD, BOOL, DWORD) { SetLastError(ERROR_ACCESS_DENIED); return NULL; }
// The current process (GetCurrentProcess() pseudo-handle) can be inspected, as on Windows: regions come
// from /proc/self/maps and reads go through process_vm_readv, so an unmapped page fails the read
// instead of faulting. Upstream's reconstruction tests map fixtures in their own process this way.
// Any other handle has no process behind it on Linux and fails.
#include <sys/uio.h>
// A caller that maps a region itself (the module-memory fuzz harness) may describe it here: the region
// and its PROT_NONE guard page on each side are then answered without parsing /proc/self/maps, which
// is slow under ASan. It must match what the kernel has mapped.
static uintptr_t pd_shim_region_base = 0, pd_shim_region_size = 0;
static inline void pd_shim_set_region(const void* base, size_t size) { pd_shim_region_base = (uintptr_t)base; pd_shim_region_size = size; }
static inline SIZE_T VirtualQueryEx(HANDLE h, LPCVOID address, PMEMORY_BASIC_INFORMATION info, SIZE_T length) {
	if (h != (HANDLE)(intptr_t)-1 || info == NULL || length < sizeof(*info)) return 0;
	const uintptr_t a = (uintptr_t)address & ~(uintptr_t)0xfff;
	if (pd_shim_region_size != 0 && a + 0x1000 >= pd_shim_region_base && a < pd_shim_region_base + pd_shim_region_size + 0x1000) {
		memset(info, 0, sizeof(*info));
		const bool inside = a >= pd_shim_region_base && a < pd_shim_region_base + pd_shim_region_size;
		const uintptr_t start = inside ? pd_shim_region_base : a;
		info->BaseAddress = (PVOID)start; info->AllocationBase = (PVOID)start;
		info->RegionSize = inside ? pd_shim_region_size : 0x1000;
		info->State = MEM_COMMIT; info->Type = MEM_PRIVATE;
		info->Protect = info->AllocationProtect = inside ? PAGE_READWRITE : PAGE_NOACCESS;
		return sizeof(*info);
	}
	FILE* maps = fopen("/proc/self/maps", "r");
	if (maps == NULL) return 0;
	char line[512];
	uintptr_t next = UINTPTR_MAX;
	memset(info, 0, sizeof(*info));
	while (fgets(line, sizeof(line), maps)) {
		unsigned long start = 0, end = 0; char perms[5] = {0};
		if (sscanf(line, "%lx-%lx %4s", &start, &end, perms) != 3) continue;
		if (a >= start && a < end) {
			info->BaseAddress = (PVOID)start; info->AllocationBase = (PVOID)start;
			info->RegionSize = end - start; info->State = MEM_COMMIT; info->Type = MEM_PRIVATE;
			const bool r = perms[0] == 'r', w = perms[1] == 'w', x = perms[2] == 'x';
			info->Protect = !r ? PAGE_NOACCESS : x ? (w ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ) : (w ? PAGE_READWRITE : PAGE_READONLY);
			info->AllocationProtect = info->Protect;
			fclose(maps);
			return sizeof(*info);
		}
		if (start > a && start < next) next = start;
	}
	fclose(maps);
	if (a >= 0x800000000000ull) return 0;
	info->BaseAddress = (PVOID)a; info->RegionSize = (next == UINTPTR_MAX ? 0x800000000000ull : next) - a;
	info->State = MEM_FREE; info->Protect = PAGE_NOACCESS;
	return sizeof(*info);
}
static inline BOOL ReadProcessMemory(HANDLE h, LPCVOID address, LPVOID out, SIZE_T size, SIZE_T* r) {
	if (r) *r = 0;
	if (h != (HANDLE)(intptr_t)-1) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
	struct iovec local = { out, size }, remote = { (void*)address, size };
	const ssize_t n = size == 0 ? 0 : process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
	if (n < 0) { SetLastError(ERROR_PARTIAL_COPY); return FALSE; }
	if (r) *r = (SIZE_T)n;
	if ((SIZE_T)n != size) { SetLastError(ERROR_PARTIAL_COPY); return FALSE; }
	return TRUE;
}
static inline BOOL WriteProcessMemory(HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T* w) { if (w) *w = 0; return FALSE; }
static inline BOOL GetExitCodeProcess(HANDLE, LPDWORD c) { if (c) *c = 0; return FALSE; }
static inline DWORD GetCurrentProcessId(void) { return (DWORD)getpid(); }
// Error-mode / abort-message switches (tests/baseline_tests.cpp's main): no-ops on Linux.
#define SEM_FAILCRITICALERRORS 0x0001
#define SEM_NOGPFAULTERRORBOX 0x0002
#define _WRITE_ABORT_MSG 0x1
#define _CALL_REPORTFAULT 0x2
static inline UINT SetErrorMode(UINT) { return 0; }
static inline unsigned int _set_abort_behavior(unsigned int, unsigned int) { return 0; }
static inline HANDLE GetCurrentProcess(void) { return (HANDLE)(intptr_t)-1; }
static inline BOOL IsWow64Process(HANDLE, PBOOL w) { if (w) *w = FALSE; return TRUE; }
static inline DWORD WaitForSingleObject(HANDLE, DWORD) { return 0; }
static inline void Sleep(DWORD ms) { usleep(ms * 1000u); }
static inline DWORD GetTickCount(void) { return 0; }
static inline LONG InterlockedIncrement(volatile LONG* v) { return __sync_add_and_fetch(v, 1); }
static inline LONG InterlockedDecrement(volatile LONG* v) { return __sync_sub_and_fetch(v, 1); }

typedef struct _MODULEINFO { LPVOID lpBaseOfDll; DWORD SizeOfImage; LPVOID EntryPoint; } MODULEINFO, *LPMODULEINFO;
static inline BOOL EnumProcessModulesEx(HANDLE, HMODULE*, DWORD, LPDWORD n, DWORD) { if (n) *n = 0; return FALSE; }
static inline BOOL EnumProcessModules(HANDLE, HMODULE*, DWORD, LPDWORD n) { if (n) *n = 0; return FALSE; }
static inline BOOL GetModuleInformation(HANDLE, HMODULE, LPMODULEINFO, DWORD) { return FALSE; }
static inline DWORD GetModuleFileNameExA(HANDLE, HMODULE, LPSTR s, DWORD n) { if (s && n) s[0] = 0; return 0; }
static inline DWORD GetModuleBaseNameA(HANDLE, HMODULE, LPSTR s, DWORD n) { if (s && n) s[0] = 0; return 0; }
static inline DWORD GetModuleFileNameA(HMODULE, LPSTR s, DWORD n) { if (s && n) s[0] = 0; return 0; }
static inline DWORD GetProcessImageFileNameA(HANDLE, LPSTR s, DWORD n) { if (s && n) s[0] = 0; return 0; }
// GetModuleHandleW(NULL) is the main executable's load address (an ELF image here, not a PE); named
// modules are never found.
extern "C" char __executable_start;
static inline HMODULE GetModuleHandleW(const wchar_t* name) { if (name) { SetLastError(ERROR_MOD_NOT_FOUND); return NULL; } return (HMODULE)&__executable_start; }

// ---- toolhelp ----
#define TH32CS_SNAPPROCESS 0x2
#define TH32CS_SNAPTHREAD 0x4
#define TH32CS_SNAPMODULE 0x8
#define TH32CS_SNAPMODULE32 0x10
#define MAX_MODULE_NAME32 255
typedef struct tagMODULEENTRY32W {
	DWORD dwSize, th32ModuleID, th32ProcessID, GlblcntUsage, ProccntUsage;
	BYTE* modBaseAddr;
	DWORD modBaseSize;
	HMODULE hModule;
	WCHAR szModule[MAX_MODULE_NAME32 + 1];
	WCHAR szExePath[MAX_PATH];
} MODULEENTRY32W, MODULEENTRY32, *LPMODULEENTRY32;
typedef struct tagPROCESSENTRY32W {
	DWORD dwSize, cntUsage, th32ProcessID;
	ULONG_PTR th32DefaultHeapID;
	DWORD th32ModuleID, cntThreads, th32ParentProcessID;
	LONG pcPriClassBase;
	DWORD dwFlags;
	WCHAR szExeFile[MAX_PATH];
} PROCESSENTRY32W, PROCESSENTRY32, *LPPROCESSENTRY32;
static inline HANDLE CreateToolhelp32Snapshot(DWORD, DWORD) { return INVALID_HANDLE_VALUE; }
static inline BOOL Module32First(HANDLE, LPMODULEENTRY32) { return FALSE; }
static inline BOOL Module32Next(HANDLE, LPMODULEENTRY32) { return FALSE; }
static inline BOOL Process32First(HANDLE, LPPROCESSENTRY32) { return FALSE; }
static inline BOOL Process32Next(HANDLE, LPPROCESSENTRY32) { return FALSE; }

// ---- critical sections (single process, real mutex) ----
#include <pthread.h>
typedef struct { pthread_mutex_t m; } CRITICAL_SECTION, *LPCRITICAL_SECTION;
static inline void InitializeCriticalSection(LPCRITICAL_SECTION c) {
	pthread_mutexattr_t a; pthread_mutexattr_init(&a); pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&c->m, &a); pthread_mutexattr_destroy(&a);
}
static inline BOOL InitializeCriticalSectionAndSpinCount(LPCRITICAL_SECTION c, DWORD) { InitializeCriticalSection(c); return TRUE; }
static inline void EnterCriticalSection(LPCRITICAL_SECTION c) { pthread_mutex_lock(&c->m); }
static inline void LeaveCriticalSection(LPCRITICAL_SECTION c) { pthread_mutex_unlock(&c->m); }
static inline void DeleteCriticalSection(LPCRITICAL_SECTION c) { pthread_mutex_destroy(&c->m); }

// ---- strings / CRT ----
static inline int WideCharToMultiByte(UINT, DWORD, LPCWSTR src, int n, LPSTR dst, int cap, LPCSTR, LPBOOL) {
	if (src == NULL) return 0;
	size_t len = n < 0 ? wcslen(src) + 1 : (size_t)n;
	if (dst == NULL || cap == 0) return (int)len;
	if ((size_t)cap < len) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
	for (size_t i = 0; i < len; ++i) dst[i] = (char)(src[i] < 0x80 ? src[i] : '?');
	return (int)len;
}
static inline int MultiByteToWideChar(UINT, DWORD, LPCSTR src, int n, LPWSTR dst, int cap) {
	if (src == NULL) return 0;
	size_t len = n < 0 ? strlen(src) + 1 : (size_t)n;
	if (dst == NULL || cap == 0) return (int)len;
	if ((size_t)cap < len) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
	for (size_t i = 0; i < len; ++i) dst[i] = (unsigned char)src[i];
	return (int)len;
}
static inline BOOL AreFileApisANSI(void) { return TRUE; }
#define _stricmp strcasecmp
// _rotl/_rotr/_rotl64/_rotr64 are clang builtins under -fms-extensions (build.sh passes it).
#define strcmpi strcasecmp
#define _strcmpi strcasecmp
#define _strnicmp strncasecmp
#define stricmp strcasecmp
#define _wcsicmp wcscasecmp
#define _strdup strdup
#define _snprintf snprintf
#define _fseeki64 fseeko
#define _ftelli64 ftello
#define lstrcmpA strcmp
#define lstrlenA(s) ((int)strlen(s))
static inline int wcscpy_s(wchar_t* d, size_t n, const wchar_t* s) { if (!d || !n || !s || wcslen(s) >= n) abort(); wcscpy(d, s); return 0; }
template <size_t N> static inline int wcscpy_s(wchar_t (&d)[N], const wchar_t* s) { return wcscpy_s(d, N, s); }
static inline size_t strnlen_s(const char* s, size_t n) { return s == NULL ? 0 : strnlen(s, n); }
static inline int strcpy_s(char* d, size_t n, const char* s) {
	if (!d || !n) return EINVAL;
	if (!s || strlen(s) >= n) { d[0] = 0; abort(); }
	memcpy(d, s, strlen(s) + 1); return 0;
}
static inline int strcat_s(char* d, size_t n, const char* s) {
	if (!d || !n || !s) return EINVAL;
	size_t l = strnlen(d, n);
	if (l == n || l + strlen(s) >= n) abort();
	memcpy(d + l, s, strlen(s) + 1); return 0;
}
static inline int strncpy_s(char* d, size_t n, const char* s, size_t c) {
	if (!d || !n) return EINVAL;
	size_t l = s ? strnlen(s, c) : 0;
	if (l >= n) abort();
	memcpy(d, s, l); d[l] = 0; return 0;
}
// MSVC sprintf_s: aborts (invalid-parameter handler) when the output does not fit.
static inline int pd_sprintf_s(char* d, size_t n, const char* f, ...) {
	va_list ap; va_start(ap, f); int r = vsnprintf(d, n, f, ap); va_end(ap);
	if (r < 0 || (size_t)r >= n) abort();
	return r;
}
#ifdef __cplusplus
template <size_t N> static inline int pd_sprintf_s(char (&d)[N], const char* f, ...) {
	va_list ap; va_start(ap, f); int r = vsnprintf(d, N, f, ap); va_end(ap);
	if (r < 0 || (size_t)r >= N) abort();
	return r;
}
// windows.h defines min/max as macros (the code relies on them, e.g. min(WORD, int), and writes
// (std::min)(...) where it means the template). Pull in every standard header the project uses first,
// so the macros cannot break them.
#ifdef __cplusplus
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <queue>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <map>
#include <sstream>
#include <fstream>
#endif
#ifdef __cplusplus
namespace std { namespace tr1 { using std::regex; using std::regex_error; using std::smatch; using std::cmatch; } }
#endif
#ifndef NOMINMAX
#ifndef min
#define min(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef max
#define max(a, b) (((a) > (b)) ? (a) : (b))
#endif
#endif

#endif
#define sprintf_s pd_sprintf_s
static inline int fopen_s(FILE** f, const char* name, const char* mode) {
	*f = fopen(name, mode); return *f ? 0 : errno;
}
static inline int _splitpath_s(const char* path, char* drive, size_t dn, char* dir, size_t dirn,
	char* fname, size_t fn, char* ext, size_t en) {
	if (!path) return EINVAL;
	const char* base = path;
	for (const char* p = path; *p; ++p) if (*p == '/' || *p == '\\') base = p + 1;
	const char* dot = strrchr(base, '.');
	size_t bl = dot ? (size_t)(dot - base) : strlen(base);
	size_t el = dot ? strlen(dot) : 0;
	size_t dl = (size_t)(base - path);
	if ((fname && bl >= fn) || (ext && el >= en) || (dir && dl >= dirn)) return ERANGE;
	if (drive && dn) drive[0] = 0;
	if (dir) { memcpy(dir, path, dl); dir[dl] = 0; }
	if (fname) { memcpy(fname, base, bl); fname[bl] = 0; }
	if (ext) { memcpy(ext, dot ? dot : "", el); ext[el] = 0; }
	return 0;
}
static inline DWORD ExpandEnvironmentStringsA(LPCSTR src, LPSTR dst, DWORD n) {
	size_t l = strlen(src) + 1;
	if (dst && n >= l) memcpy(dst, src, l);
	return (DWORD)l;
}

// ---- files ----
#define FILE_ATTRIBUTE_READONLY 0x1
#define FILE_ATTRIBUTE_HIDDEN 0x2
#define FILE_ATTRIBUTE_SYSTEM 0x4
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define FILE_ATTRIBUTE_ARCHIVE 0x20
#define FILE_ATTRIBUTE_DEVICE 0x40
#define FILE_ATTRIBUTE_NORMAL 0x80
#define FILE_ATTRIBUTE_REPARSE_POINT 0x400
#define INVALID_FILE_ATTRIBUTES ((DWORD)-1)
#define FILE_READ_ATTRIBUTES 0x80
#define FILE_SHARE_READ 1
#define FILE_SHARE_WRITE 2
#define FILE_SHARE_DELETE 4
#define OPEN_EXISTING 3
#define CREATE_NEW 1
#define FILE_FLAG_BACKUP_SEMANTICS 0x02000000
#define FILE_FLAG_OPEN_REPARSE_POINT 0x00200000
static inline void pd_to_posix(const char* in, char* out, size_t n);
static inline DWORD GetFileAttributesA(LPCSTR p) {
	char path[MAX_PATH * 2]; pd_to_posix(p, path, sizeof(path));
	struct stat st; if (stat(path, &st) != 0) return INVALID_FILE_ATTRIBUTES;
	return S_ISDIR(st.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
}
typedef struct _FILETIME { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
typedef struct _BY_HANDLE_FILE_INFORMATION {
	DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
	DWORD dwVolumeSerialNumber, nFileSizeHigh, nFileSizeLow, nNumberOfLinks, nFileIndexHigh, nFileIndexLow;
} BY_HANDLE_FILE_INFORMATION;
typedef struct _FILE_DISPOSITION_INFO { BOOLEAN DeleteFile; } FILE_DISPOSITION_INFO;
typedef enum { FileDispositionInfo = 4 } FILE_INFO_BY_HANDLE_CLASS;
typedef struct _SECURITY_ATTRIBUTES { DWORD nLength; LPVOID lpSecurityDescriptor; BOOL bInheritHandle; } SECURITY_ATTRIBUTES, *LPSECURITY_ATTRIBUTES;
typedef struct _OVERLAPPED { ULONG_PTR Internal, InternalHigh; HANDLE hEvent; } OVERLAPPED, *LPOVERLAPPED;
// Dump output (pd/dump_output.h) opens a drive root and walks/creates each component relative to it
// without following reparse points. POSIX equivalent: the Linux path "/a/b" is presented as "C:\a\b",
// the root is an O_DIRECTORY fd and every component is opened with openat(..., O_NOFOLLOW), the new
// dump with O_CREAT|O_EXCL. File handles are fds tagged into a range no other handle uses.
#include <fcntl.h>
#define PD_FD_TAG ((uintptr_t)0x7d000000)
static inline HANDLE pd_fd_handle(int fd) { return fd < 0 ? INVALID_HANDLE_VALUE : (HANDLE)(PD_FD_TAG + (uintptr_t)fd); }
static inline int pd_handle_fd(HANDLE h) {
	uintptr_t v = (uintptr_t)h;
	return v >= PD_FD_TAG && v < PD_FD_TAG + 0x100000 ? (int)(v - PD_FD_TAG) : -1;
}
static inline void pd_to_posix(const char* in, char* out, size_t n) {
	if (in[0] && in[1] == ':' && in[2] == '\\') in += 2;
	size_t i = 0;
	for (; in[i] && i + 1 < n; ++i) out[i] = in[i] == '\\' ? '/' : in[i];
	out[i] = 0;
}
static inline BOOL CloseHandle(HANDLE h) { int fd = pd_handle_fd(h); if (fd >= 0) return close(fd) == 0; return TRUE; }
static inline HANDLE CreateFileA(LPCSTR p, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE) {
	char path[MAX_PATH * 2]; pd_to_posix(p, path, sizeof(path));
	int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) SetLastError(ERROR_ACCESS_DENIED);
	return pd_fd_handle(fd);
}
static inline BOOL GetFileInformationByHandle(HANDLE h, BY_HANDLE_FILE_INFORMATION* info) {
	struct stat st; int fd = pd_handle_fd(h);
	if (fd < 0 || fstat(fd, &st) != 0) return FALSE;
	memset(info, 0, sizeof(*info));
	info->dwFileAttributes = S_ISDIR(st.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
	return TRUE;
}
static inline BOOL WriteFile(HANDLE h, LPCVOID d, DWORD n, LPDWORD w, LPOVERLAPPED) {
	int fd = pd_handle_fd(h); if (w) *w = 0;
	if (fd < 0) return FALSE;
	ssize_t r = write(fd, d, n);
	if (r < 0) return FALSE;
	if (w) *w = (DWORD)r;
	return TRUE;
}
static inline BOOL FlushFileBuffers(HANDLE h) { return pd_handle_fd(h) >= 0; }
static inline BOOL SetFileInformationByHandle(HANDLE h, FILE_INFO_BY_HANDLE_CLASS, LPVOID, DWORD) { return pd_handle_fd(h) >= 0; }
static inline DWORD GetFullPathNameA(LPCSTR p, DWORD n, LPSTR out, LPSTR* fp) {
	char abs[MAX_PATH * 2];
	if (fp) *fp = NULL;
	if (p[0] == '\\' && p[1] == '\\') {
		// UNC and device paths (\\server\share, \\.\NUL) are returned unchanged, as on Windows.
		size_t l = strlen(p);
		if (l + 1 > n) return (DWORD)(l + 1);
		memcpy(out, p, l + 1); return (DWORD)l;
	}
	if (p[0] == '/') snprintf(abs, sizeof(abs), "%s", p);
	else if (p[0] && p[1] == ':') snprintf(abs, sizeof(abs), "%s", p + 2);
	else { char cwd[MAX_PATH]; if (!getcwd(cwd, sizeof(cwd))) return 0; snprintf(abs, sizeof(abs), "%s/%s", cwd, p); }
	char res[MAX_PATH * 2 + 2];
	snprintf(res, sizeof(res), "C:%s", abs);
	for (char* c = res; *c; ++c) if (*c == '/') *c = '\\';
	size_t l = strlen(res);
	if (l + 1 > n) return (DWORD)(l + 1);
	memcpy(out, res, l + 1); return (DWORD)l;
}
static inline DWORD GetFullPathNameW(LPCWSTR p, DWORD n, LPWSTR out, LPWSTR* fp) {
	size_t l = wcslen(p);
	if (fp) *fp = NULL;
	if (l + 1 > n) return (DWORD)(l + 1);
	wmemcpy(out, p, l + 1); return (DWORD)l;
}

// Win32 file APIs take '\\'-separated paths, and upstream's tests build them as root + "\\name" over a
// temp path. As on Windows, '\\' is a separator here (pd_to_posix), and "C:" is the Linux root.
static inline BOOL DeleteFileA(LPCSTR p) { char path[MAX_PATH * 2]; pd_to_posix(p, path, sizeof(path)); return unlink(path) == 0; }
// The CRT's fopen accepts the same paths (pd/pe_hash_database.cpp opens root + "\\" + name).
static inline FILE* pd_shim_fopen(const char* p, const char* mode) {
	if (p == NULL) { errno = EINVAL; return NULL; }
	char path[MAX_PATH * 2]; pd_to_posix(p, path, sizeof(path)); return fopen(path, mode);
}
#define fopen pd_shim_fopen
static inline BOOL CreateDirectoryA(LPCSTR p, LPSECURITY_ATTRIBUTES) {
	char path[MAX_PATH * 2]; pd_to_posix(p, path, sizeof(path));
	if (mkdir(path, 0777) == 0) return TRUE;
	SetLastError(errno == EEXIST ? ERROR_ALREADY_EXISTS : errno == ENOENT ? ERROR_PATH_NOT_FOUND : ERROR_ACCESS_DENIED);
	return FALSE;
}
static inline BOOL RemoveDirectoryA(LPCSTR p) {
	char path[MAX_PATH * 2]; pd_to_posix(p, path, sizeof(path));
	if (rmdir(path) == 0) return TRUE;
	SetLastError(errno == ENOENT ? ERROR_FILE_NOT_FOUND : ERROR_ACCESS_DENIED);
	return FALSE;
}
// CopyFile: with bFailIfExists an existing destination is left alone and the call fails (O_EXCL).
static inline BOOL CopyFileA(LPCSTR from, LPCSTR to, BOOL bFailIfExists) {
	char src[MAX_PATH * 2], dst[MAX_PATH * 2];
	pd_to_posix(from, src, sizeof(src)); pd_to_posix(to, dst, sizeof(dst));
	const int in = open(src, O_RDONLY | O_CLOEXEC);
	if (in < 0) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
	const int out = open(dst, O_WRONLY | O_CREAT | O_CLOEXEC | (bFailIfExists ? O_EXCL : O_TRUNC), 0666);
	if (out < 0) { SetLastError(errno == EEXIST ? ERROR_FILE_EXISTS : ERROR_ACCESS_DENIED); close(in); return FALSE; }
	char buffer[65536]; ssize_t n; bool ok = true;
	while ((n = read(in, buffer, sizeof(buffer))) > 0)
		for (ssize_t done = 0; done < n; ) { ssize_t w = write(out, buffer + done, (size_t)(n - done)); if (w <= 0) { ok = false; break; } done += w; }
	if (n < 0) ok = false;
	close(in);
	if (close(out) != 0) ok = false;
	if (!ok) { unlink(dst); SetLastError(ERROR_ACCESS_DENIED); }
	return ok;
}
static inline DWORD GetTempPathA(DWORD n, LPSTR out) {
	const char* t = getenv("TMPDIR"); if (!t || !*t) t = "/tmp";
	size_t l = strlen(t) + 1;
	if (l + 1 > n) return (DWORD)(l + 1);
	memcpy(out, t, l - 1); out[l - 1] = '/'; out[l] = 0; return (DWORD)l;
}
static inline UINT GetTempFileNameA(LPCSTR dir, LPCSTR prefix, UINT, LPSTR out) {
	snprintf(out, MAX_PATH, "%s%.3sXXXXXX", dir, prefix);
	int fd = mkstemp(out); if (fd < 0) return 0;
	close(fd); return 1;
}

// FindFirstFile family (used by the vendored pd/dirent.h); directory walking is not fuzzed.
typedef struct _WIN32_FIND_DATAW {
	DWORD dwFileAttributes; FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
	DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
	WCHAR cFileName[MAX_PATH]; WCHAR cAlternateFileName[14];
} WIN32_FIND_DATAW, *LPWIN32_FIND_DATAW;
typedef enum { FindExInfoStandard } FINDEX_INFO_LEVELS;
typedef enum { FindExSearchNameMatch } FINDEX_SEARCH_OPS;
// The search handle wraps a directory fd read with getdents64: pd/dirent.h itself defines DIR, opendir
// and readdir over this API, so libc's <dirent.h> cannot be used here. The pattern's last component
// ("*" from dirent.h) is matched with fnmatch.
#include <sys/syscall.h>
struct pd_find { int fd; long pos, len; char buf[8192]; char path[MAX_PATH * 2]; char spec[MAX_PATH]; };
struct pd_dirent64 { uint64_t d_ino; int64_t d_off; unsigned short d_reclen; unsigned char d_type; char d_name[1]; };
static inline BOOL pd_find_fill(pd_find* f, LPWIN32_FIND_DATAW data) {
	for (;;) {
		if (f->pos >= f->len) {
			f->len = syscall(SYS_getdents64, f->fd, f->buf, sizeof(f->buf)); f->pos = 0;
			if (f->len <= 0) break;
		}
		const pd_dirent64* e = (const pd_dirent64*)(f->buf + f->pos);
		f->pos += e->d_reclen;
		if (fnmatch(f->spec, e->d_name, FNM_CASEFOLD) != 0) continue;
		memset(data, 0, sizeof(*data));
		struct stat st;
		if (fstatat(f->fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
			data->dwFileAttributes = S_ISDIR(st.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : S_ISLNK(st.st_mode) ? FILE_ATTRIBUTE_REPARSE_POINT :
				S_ISREG(st.st_mode) ? FILE_ATTRIBUTE_NORMAL : FILE_ATTRIBUTE_DEVICE;
			data->nFileSizeHigh = (DWORD)((uint64_t)st.st_size >> 32); data->nFileSizeLow = (DWORD)st.st_size;
		}
		else data->dwFileAttributes = FILE_ATTRIBUTE_NORMAL;
		if (MultiByteToWideChar(CP_UTF8, 0, e->d_name, -1, data->cFileName, MAX_PATH) == 0) continue;
		return TRUE;
	}
	SetLastError(ERROR_NO_MORE_FILES);
	return FALSE;
}
static inline HANDLE FindFirstFileExW(LPCWSTR pattern, FINDEX_INFO_LEVELS, LPVOID data, FINDEX_SEARCH_OPS, LPVOID, DWORD) {
	char narrow[MAX_PATH * 4];
	if (pattern == NULL || WideCharToMultiByte(CP_UTF8, 0, pattern, -1, narrow, sizeof(narrow), NULL, NULL) == 0) { SetLastError(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
	pd_find* f = (pd_find*)calloc(1, sizeof(pd_find));
	if (f == NULL) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
	pd_to_posix(narrow, f->path, sizeof(f->path));
	char* slash = strrchr(f->path, '/');
	if (slash == NULL) { snprintf(f->spec, sizeof(f->spec), "%s", f->path); snprintf(f->path, sizeof(f->path), "."); }
	else { snprintf(f->spec, sizeof(f->spec), "%s", slash + 1); if (slash == f->path) slash[1] = 0; else *slash = 0; }
	f->fd = open(f->path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (f->fd < 0 || !pd_find_fill(f, (LPWIN32_FIND_DATAW)data)) {
		if (f->fd >= 0) close(f->fd);
		free(f); SetLastError(ERROR_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE;
	}
	return (HANDLE)f;
}
static inline BOOL FindNextFileW(HANDLE h, LPWIN32_FIND_DATAW data) {
	if (h == NULL || h == INVALID_HANDLE_VALUE) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
	return pd_find_fill((pd_find*)h, data);
}
static inline BOOL FindClose(HANDLE h) {
	if (h == NULL || h == INVALID_HANDLE_VALUE) return FALSE;
	pd_find* f = (pd_find*)h; close(f->fd); free(f); return TRUE;
}

// ---- VirtualAlloc family (current process only), on mmap/mprotect ----
// Each allocation is bracketed by a PROT_NONE page on both sides, so /proc/self/maps (VirtualQueryEx)
// reports it as its own region, as Windows does, rather than merged with a neighbouring mapping.
#include <sys/mman.h>
#define MEM_DECOMMIT 0x4000
#define MEM_RELEASE 0x8000
typedef struct _SYSTEM_INFO {
	WORD wProcessorArchitecture, wReserved; DWORD dwPageSize;
	LPVOID lpMinimumApplicationAddress, lpMaximumApplicationAddress; ULONG_PTR dwActiveProcessorMask;
	DWORD dwNumberOfProcessors, dwProcessorType, dwAllocationGranularity; WORD wProcessorLevel, wProcessorRevision;
} SYSTEM_INFO, *LPSYSTEM_INFO;
static inline void GetSystemInfo(LPSYSTEM_INFO info) {
	memset(info, 0, sizeof(*info));
	info->dwPageSize = (DWORD)sysconf(_SC_PAGESIZE); info->dwAllocationGranularity = 0x10000;
	info->lpMinimumApplicationAddress = (LPVOID)0x10000; info->lpMaximumApplicationAddress = (LPVOID)0x7ffffffeffffull;
	long cpus = sysconf(_SC_NPROCESSORS_ONLN); info->dwNumberOfProcessors = cpus > 0 ? (DWORD)cpus : 1;
}
static inline int pd_page_prot(DWORD protect) {
	switch (protect & 0xff) {
	case PAGE_READONLY: return PROT_READ;
	case PAGE_READWRITE: case PAGE_WRITECOPY: return PROT_READ | PROT_WRITE;
	case PAGE_EXECUTE: case PAGE_EXECUTE_READ: return PROT_READ | PROT_EXEC;
	case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY: return PROT_READ | PROT_WRITE | PROT_EXEC;
	case PAGE_NOACCESS: return PROT_NONE;
	default: return -1;
	}
}
static inline LPVOID VirtualAlloc(LPVOID address, SIZE_T size, DWORD type, DWORD protect) {
	const size_t page = (size_t)sysconf(_SC_PAGESIZE);
	const int prot = pd_page_prot(protect);
	if (address != NULL || size == 0 || prot < 0 || !(type & MEM_COMMIT)) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
	const size_t body = (size + page - 1) & ~(page - 1);
	unsigned char* region = (unsigned char*)mmap(NULL, body + 3 * page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (region == MAP_FAILED) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
	// Page 0 records the body size for VirtualFree; page 1 is the leading guard.
	if (mprotect(region, page, PROT_READ | PROT_WRITE) != 0 || mprotect(region + 2 * page, body, prot) != 0) {
		munmap(region, body + 3 * page); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL;
	}
	*(size_t*)region = body;
	mprotect(region, page, PROT_READ);
	return region + 2 * page;
}
static inline BOOL VirtualProtect(LPVOID address, SIZE_T size, DWORD protect, PDWORD old) {
	const size_t page = (size_t)sysconf(_SC_PAGESIZE);
	const int prot = pd_page_prot(protect);
	const uintptr_t start = (uintptr_t)address & ~(uintptr_t)(page - 1);
	const uintptr_t end = ((uintptr_t)address + size + page - 1) & ~(uintptr_t)(page - 1);
	if (prot < 0 || old == NULL || mprotect((void*)start, end - start, prot) != 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
	*old = PAGE_READWRITE;
	return TRUE;
}
static inline BOOL VirtualFree(LPVOID address, SIZE_T size, DWORD type) {
	const size_t page = (size_t)sysconf(_SC_PAGESIZE);
	if (address == NULL || type != MEM_RELEASE || size != 0) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
	unsigned char* region = (unsigned char*)address - 2 * page;
	return munmap(region, *(size_t*)region + 3 * page) == 0;
}

// ---- FormatMessage (PrintLastError) ----
#define FORMAT_MESSAGE_ALLOCATE_BUFFER 0x100
#define FORMAT_MESSAGE_FROM_SYSTEM 0x1000
#define FORMAT_MESSAGE_IGNORE_INSERTS 0x200
#define LANG_NEUTRAL 0
#define SUBLANG_DEFAULT 1
#define MAKELANGID(p, s) ((((WORD)(s)) << 10) | (WORD)(p))
#define LMEM_ZEROINIT 0x40
static inline HLOCAL LocalAlloc(UINT, SIZE_T n) { return calloc(1, n); }
static inline HLOCAL LocalFree(HLOCAL p) { free(p); return NULL; }
#include <malloc.h>
static inline SIZE_T LocalSize(HLOCAL p) { return malloc_usable_size(p); }
#define lstrlen wcslen
#define lstrlenW wcslen
static inline DWORD FormatMessageW(DWORD, LPCVOID, DWORD code, DWORD, LPWSTR out, DWORD, va_list*) {
	wchar_t* msg = (wchar_t*)calloc(32, sizeof(wchar_t));
	swprintf(msg, 32, L"Win32 error %u", (unsigned)code);
	*(wchar_t**)out = msg;
	return (DWORD)wcslen(msg);
}
#define FormatMessage FormatMessageW
// Windows wide printf reads %s as a wide string; glibc needs %ls.
static inline int StringCchPrintfW(LPWSTR d, size_t n, LPCWSTR f, ...) {
	wchar_t fmt[256]; size_t j = 0;
	for (size_t i = 0; f[i] && j + 3 < _countof(fmt); ++i) {
		fmt[j++] = f[i];
		if (f[i] == L'%' && f[i + 1] == L's') fmt[j++] = L'l';
	}
	fmt[j] = 0;
	va_list ap; va_start(ap, f); int r = vswprintf(d, n, fmt, ap); va_end(ap);
	return r < 0 ? -1 : 0;
}
#define StringCchPrintf StringCchPrintfW

// windows.h defines min/max as macros (the code relies on them, e.g. min(WORD, int), and writes
// (std::min)(...) where it means the template). Pull in every standard header the project uses first,
// so the macros cannot break them.
#ifdef __cplusplus
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <exception>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <queue>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <map>
#include <sstream>
#include <fstream>
#endif
#ifdef __cplusplus
namespace std { namespace tr1 { using std::regex; using std::regex_error; using std::smatch; using std::cmatch; } }
#endif
#ifndef NOMINMAX
#ifndef min
#define min(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef max
#define max(a, b) (((a) > (b)) ? (a) : (b))
#endif
#endif

#endif
