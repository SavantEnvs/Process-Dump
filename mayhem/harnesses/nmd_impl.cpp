// The vendored nmd_assembly.h disassembler is single-header; upstream instantiates it in pd/pd.cpp
// (the Windows CLI, not built here), so the Linux build instantiates it in this TU.
#define NMD_ASSEMBLY_IMPLEMENTATION
#include "nmd_assembly.h"
