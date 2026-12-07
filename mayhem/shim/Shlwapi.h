#pragma once
#include "windows.h"
static inline BOOL PathFileExistsA(LPCSTR p) { return access(p, F_OK) == 0; }
// PathMatchSpec(W): filters are wide on Windows; match with fnmatch on a narrowed copy.
static inline BOOL PathMatchSpecW(LPCWSTR file, LPCWSTR spec) {
	char f[MAX_PATH * 4], s[MAX_PATH * 4];
	if (WideCharToMultiByte(CP_ACP, 0, file, -1, f, sizeof(f), NULL, NULL) == 0) return FALSE;
	if (WideCharToMultiByte(CP_ACP, 0, spec, -1, s, sizeof(s), NULL, NULL) == 0) return FALSE;
	return fnmatch(s, f, FNM_CASEFOLD) == 0;
}
#define PathMatchSpec PathMatchSpecW
