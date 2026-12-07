#pragma once
#include "windows.h"
typedef struct _UNICODE_STRING { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING, *PUNICODE_STRING;
typedef struct _OBJECT_ATTRIBUTES {
	ULONG Length; HANDLE RootDirectory; PUNICODE_STRING ObjectName; ULONG Attributes;
	PVOID SecurityDescriptor, SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;
typedef struct _IO_STATUS_BLOCK { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;
typedef union _LARGE_INTEGER { struct { DWORD LowPart; LONG HighPart; }; LONGLONG QuadPart; } LARGE_INTEGER, *PLARGE_INTEGER;
#define OBJ_CASE_INSENSITIVE 0x40
#define OBJ_DONT_REPARSE 0x1000
#define FILE_OPEN 1
#define FILE_CREATE 2
#define FILE_DIRECTORY_FILE 0x1
#define FILE_NON_DIRECTORY_FILE 0x40
#define FILE_SYNCHRONOUS_IO_NONALERT 0x20
#define FILE_OPEN_REPARSE_POINT 0x00200000
// openat() relative to the root fd, never following a symlink in the final component (OBJ_DONT_REPARSE);
// FILE_CREATE never overwrites (O_EXCL).
static inline NTSTATUS NtCreateFile(PHANDLE h, ACCESS_MASK, POBJECT_ATTRIBUTES attr, PIO_STATUS_BLOCK, PLARGE_INTEGER,
	ULONG, ULONG, ULONG disposition, ULONG options, PVOID, ULONG) {
	*h = INVALID_HANDLE_VALUE;
	int root = pd_handle_fd(attr->RootDirectory);
	if (root < 0 || attr->ObjectName == NULL) return (NTSTATUS)0xC0000008;
	char name[MAX_PATH * 4]; size_t n = attr->ObjectName->Length / sizeof(WCHAR), i = 0;
	for (; i < n && i + 1 < sizeof(name); ++i) {
		WCHAR c = attr->ObjectName->Buffer[i];
		name[i] = c == L'\\' ? '/' : (char)c;
	}
	name[i] = 0;
	int fd = (options & FILE_DIRECTORY_FILE)
		? openat(root, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
		: openat(root, name, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | (disposition == FILE_CREATE ? O_CREAT | O_EXCL : 0), 0600);
	if (fd < 0) return (NTSTATUS)0xC0000022;
	*h = pd_fd_handle(fd);
	return 0;
}
static inline ULONG RtlNtStatusToDosError(NTSTATUS) { return ERROR_ACCESS_DENIED; }
