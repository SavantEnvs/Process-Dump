// Shared helpers for the Process-Dump fuzz harnesses. Process-Dump reads PE images only through
// file_stream (fopen/fseek on a path), so each input is written to one scratch file in $TMPDIR that
// is truncated and rewritten for every input.
#pragma once
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <string>

static std::string pd_fuzz_scratch_dir()
{
	static std::string dir;
	if (dir.empty())
	{
		const char* tmp = getenv("TMPDIR");
		std::string pattern = std::string(tmp && *tmp ? tmp : "/tmp") + "/pdfuzzXXXXXX";
		char* made = mkdtemp(&pattern[0]);
		if (made == NULL)
			abort();
		dir = made;
	}
	return dir;
}

static bool pd_fuzz_write(const std::string& path, const unsigned char* data, size_t size)
{
	FILE* f = fopen(path.c_str(), "wb");
	if (f == NULL)
		abort();
	const bool ok = size == 0 || fwrite(data, 1, size, f) == size;
	fclose(f);
	return ok;
}
