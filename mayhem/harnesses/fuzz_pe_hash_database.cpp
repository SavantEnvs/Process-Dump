// Fuzzes the `pd -db add <dir>` / `-db remove` path: pe_hash_database::add_file and remove_file parse
// a candidate PE file (header, sections, module hash, entrypoint hash via the nmd disassembler), then
// the clean/entrypoint databases are queried and saved. The input is the raw PE file. The three
// database files live in the harness's scratch dir and are deleted before every input, so each
// input starts from an empty database.
#include "pe_hash_database.h"
#include "pd_fuzz_common.h"

bool global_flag_verbose = false;

extern "C" int LLVMFuzzerTestOneInput(const unsigned char* data, size_t size)
{
	static const std::string dir = pd_fuzz_scratch_dir();
	static const std::string pe = dir + "/candidate.dll";
	static const std::string clean = dir + "/clean.hashes";
	static const std::string ep = dir + "/ep.hashes";
	static const std::string epshort = dir + "/epshort.hashes";
	unlink(clean.c_str());
	unlink(ep.c_str());
	unlink(epshort.c_str());
	if (!pd_fuzz_write(pe, data, size))
		return 0;

	std::string p = pe, c = clean, e = ep, s = epshort;
	pe_hash_database db(&c[0], &e[0], &s[0]);
	if (db.add_file(&p[0]))
	{
		(void)db.count();
		(void)db.count_eps();
		(void)db.count_epshorts();
		(void)db.snapshot_entrypoints();
		db.save();
		db.remove_file(&p[0]);
	}
	return 0;
}
