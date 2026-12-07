// Fuzzes Process-Dump's main use: rebuilding a PE module from another process's memory
// (pe_header(HANDLE, base, ...) over process_stream: VirtualQueryEx + ReadProcessMemory). The input
// is the module's in-memory image. It is placed in its own mapping between two PROT_NONE guard pages,
// so the region the shim reports (registered with pd_shim_set_region) is exactly the input (like a committed module
// region on Windows) and pd's reads past it fail the same way every time. The module is then parsed
// and reconstructed with pd's defaults (import reconstruction, entrypoint hashing) and also with a
// forced header rebuild, the path pd takes for modules whose header was wiped (-g).
#include "pe_header.h"
#include "pd_fuzz_common.h"
#include <sys/mman.h>

bool global_flag_verbose = false;

static void reconstruct(unsigned char* base, bool force_header)
{
	PD_OPTIONS options;
	options.NumberOfThreads = 1;
	options.ForceGenHeader = force_header;
	pe_header header(GetCurrentProcess(), base, NULL, &options);
	if (!header.process_pe_header())
		return;
	if (!header.process_sections())
		return;
	header.process_export_directory();
	header.process_import_directory();
	header.process_hash();
	header.process_hash_ep();
	export_list exports;
	if (header.get_exports() != NULL)
		exports.add_exports(header.get_exports());
	(void)header.get_imports_information(&exports);
	header.process_disk_image(&exports, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const unsigned char* data, size_t size)
{
	if (size == 0)
		return 0;
	const size_t page = (size_t)sysconf(_SC_PAGESIZE);
	const size_t body = (size + page - 1) / page * page;
	unsigned char* region = (unsigned char*)mmap(NULL, body + 2 * page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (region == MAP_FAILED)
		abort();
	unsigned char* base = region + page;
	if (mprotect(base, body, PROT_READ | PROT_WRITE) != 0)
		abort();
	memcpy(base, data, size);
	pd_shim_set_region(base, body);
	reconstruct(base, false);
	reconstruct(base, true);
	pd_shim_set_region(NULL, 0);
	munmap(region, body + 2 * page);
	return 0;
}
