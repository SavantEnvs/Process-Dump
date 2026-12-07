// Fuzzes Process-Dump's PE parser and module reconstruction (pd/pe_header.cpp, export_list.cpp,
// pe_imports.cpp, hash.cpp) on an untrusted PE file, in the order pd uses for a module it dumps:
// headers, sections, export/import/relocation directories, hashes, import summary and the
// disk-image rebuild (import reconstruction + entrypoint hashing on, the pd CLI defaults) and the
// dump write.
// The input is the raw PE file.
#include "pe_header.h"
#include "pd_fuzz_common.h"

bool global_flag_verbose = false;

extern "C" int LLVMFuzzerTestOneInput(const unsigned char* data, size_t size)
{
	static const std::string path = pd_fuzz_scratch_dir() + "/input.exe";
	if (!pd_fuzz_write(path, data, size))
		return 0;

	PD_OPTIONS options; // pd's defaults: ImportRec, EntryPointHash and DumpChunks on
	options.NumberOfThreads = 1;
	std::string name = path;
	pe_header header(&name[0], &options);
	if (!header.process_pe_header())
		return 0;
	if (!header.process_sections())
		return 0;
	header.process_export_directory();
	header.process_import_directory();
	header.process_hash();
	header.process_hash_ep();
	(void)header.get_hash();
	(void)header.get_hash_ep();
	(void)header.get_hash_ep_short();
	(void)header.is_64();
	(void)header.is_dll();
	(void)header.is_exe();
	(void)header.is_sys();
	(void)header.get_name();

	export_list exports;
	if (header.get_exports() != NULL)
		exports.add_exports(header.get_exports());
	(void)header.get_imports_information(&exports);
	if (header.process_disk_image(&exports, NULL))
	{
		// pd writes the rebuilt module next; dumps never overwrite, so clear the previous one.
		static const std::string out = pd_fuzz_scratch_dir() + "/dump.exe";
		unlink(out.c_str());
		std::string dump = out;
		header.write_image(&dump[0]);
	}
	return 0;
}
