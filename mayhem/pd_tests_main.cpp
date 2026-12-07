// Linux runner for Process-Dump's own test suite (tests/baseline_tests.cpp and its append_* suites).
//
// Upstream's runner is tests/baseline_tests.cpp's main(). It is compiled here unchanged, with its main()
// renamed, so its 12 inline tests (static functions) can be registered; this file then adds the suites
// that run on Linux against mayhem/shim. Suites not built, and why, are listed in EXCLUDED below.
// Individual tests that cannot pass on Linux are skipped by name in SKIPPED, with the reason printed.
#define main pd_upstream_baseline_main
#include "baseline_tests.cpp"
#undef main

// baseline_tests.cpp's main() dispatches to these benchmark/fixture modes; their sources
// (performance_benchmarks.cpp, reexecution_probe.cpp, system_benchmark.cpp) drive live processes and
// are not built, and this runner never calls that main().
int run_performance_benchmark(int, char**) { return 1; }
int run_reexecution_probe(int, char**) { return 1; }
int run_reexecution_fixture() { return 1; }
int run_system_fixture() { return 1; }
int run_system_benchmark(int, char**) { return 1; }

// Excluded suites: their sources are not compiled. baseline_tests.cpp's (renamed, never called) main()
// still references their append_* functions, so they are defined empty here to link.
//   name_safety_tests  links dump_process (pd/dump_process.cpp), the live-process dumper, which pulls in the
//                      remote-thread terminate hooks (VirtualAllocEx, DuplicateHandle, CreateRemoteThread)
//   hook_tests         those remote-thread terminate-monitor hooks (pd/terminate_monitor_hook.cpp)
//   pipeline_tests     VirtualAlloc'd live modules dumped through dump_process (pd/dump_process.cpp)
// The stream, output and scheduling suites are built (build.sh step 3); the shim provides the
// VirtualAlloc family (mmap/mprotect), the directory API (mkdir/rmdir/opendir) and CopyFileA they use.
void append_name_safety_tests(std::vector<test_case>&) {}
void append_hook_tests(std::vector<test_case>&) {}
void append_pipeline_tests(std::vector<test_case>&) {}
static const struct { const char* name; const char* reason; } SKIPPED[] = {
	{"stream-borrowed-handle",
	 "needs OpenProcess on the own PID and GetExitCodeProcess on that handle; the shim's OpenProcess always "
	 "fails, as no other process handle exists on Linux"},
	{"borrowed-process-handle-identity",
	 "needs OpenProcess on the own PID and a PE image at GetModuleHandleW(NULL); the shim's OpenProcess "
	 "always fails and a Linux executable is ELF"},
};

int main()
{
	setvbuf(stdout, NULL, _IONBF, 0);
	std::vector<test_case> tests = {
		{"crc-vectors", crc_vectors}, {"file-stream", file_stream_roundtrip},
		{"process-stream", process_stream_roundtrip},
		{"pe32-roundtrip", [] { pe_roundtrip(false, false); }},
		{"pe64-roundtrip", [] { pe_roundtrip(true, false); }},
		{"pe32-import-reconstruction", [] { pe_roundtrip(false, true); }},
		{"pe64-import-reconstruction", [] { pe_roundtrip(true, true); }},
		{"imports32", [] { import_table_roundtrip(false); }},
		{"imports64", [] { import_table_roundtrip(true); }},
		{"export-lookup", export_lookup}, {"database-roundtrip", database_roundtrip},
		{"queue-fifo", queue_fifo}
	};
	append_stream_tests(tests);
	append_pe_safety_tests(tests);
	append_output_tests(tests);
	append_reconstruction_tests(tests);
	append_performance_tests(tests);
	append_reexecution_tests(tests);
	append_scheduling_tests(tests);
	append_entrypoint_tests(tests);
	int failures = 0, count = 0, skipped = 0;
	for (const auto& test : tests)
	{
		const char* skip = NULL;
		for (const auto& s : SKIPPED)
			if (strcmp(s.name, test.first) == 0) skip = s.reason;
		if (skip) { ++skipped; printf("SKIP %s: %s\n", test.first, skip); continue; }
		++count;
		try { test.second(); printf("PASS %s\n", test.first); }
		catch (const std::exception& error) { ++failures; printf("FAIL %s: %s\n", test.first, error.what()); }
	}
	printf("RESULT %d tests, %d failures, %d skipped\n", count, failures, skipped);
	return failures || count == 0 ? 1 : 0;
}
