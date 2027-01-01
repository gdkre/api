#ifndef GDK_BACKEND_H
#define GDK_BACKEND_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define GDK_BACKEND_ABI_VERSION 2

typedef uint32_t GdkStatus;
enum {
    GDK_OK = 0,
    GDK_INVALID_ARGUMENT = 1,
    GDK_LICENSE_REQUIRED = 2,
    GDK_IO_ERROR = 3,
    GDK_INVALID_BINARY = 4,
    GDK_ANALYSIS_REQUIRED = 5,
    GDK_FUNCTION_UNAVAILABLE = 6,
    GDK_BACKEND_ERROR = 7,
    GDK_PERMISSION_DENIED = 8,
    GDK_UNSUPPORTED = 9,
    GDK_SUPERVISOR_UNAVAILABLE = 10
};

typedef uint32_t GdkArchitecture;
enum {
    GDK_ARCH_UNKNOWN = 0,
    GDK_ARCH_X86 = 1,
    GDK_ARCH_X64 = 2,
    GDK_ARCH_ARM = 3,
    GDK_ARCH_THUMB = 4,
    GDK_ARCH_ARM64 = 5,
    GDK_ARCH_X86_16 = 6
};

typedef uint32_t GdkILTier;
enum {
    GDK_IL_LOW = 0,
    GDK_IL_LOW_SSA = 1,
    GDK_IL_MED = 2,
    GDK_IL_MED_SSA = 3,
    GDK_IL_HIGH = 4,
    GDK_IL_HIGH_SSA = 5,
    GDK_IL_PSEUDO_C = 6,
    GDK_IL_SEMANTIC_SSA = 7,
    GDK_IL_PSEUDO_CPP = 99
};

enum {
    GDK_ANALYSIS_DISCOVER_CALLS = 1u << 0,
    GDK_ANALYSIS_CONTROL_FLOW = 1u << 1,
    GDK_ANALYSIS_REFERENCES = 1u << 2,
    GDK_ANALYSIS_STRINGS = 1u << 3,
    GDK_ANALYSIS_POINTER_SCAN = 1u << 4,
    GDK_ANALYSIS_PARSE_UNWIND_INFO = 1u << 5,
    GDK_ANALYSIS_DEMANGLE_SYMBOLS = 1u << 6,
    GDK_ANALYSIS_FAST_FUNCTION_SIZING = 1u << 7
};

enum {
    GDK_SECTION_READ = 1u << 0,
    GDK_SECTION_WRITE = 1u << 1,
    GDK_SECTION_EXECUTE = 1u << 2
};

enum {
    GDK_FUNC_ENTRY_POINT = 1u << 0
};

enum {
    GDK_DATA_IMPORT = 0,
    GDK_DATA_EXPORT = 1,
    GDK_DATA_STRING = 2,
    GDK_DATA_POINTER = 3,
    GDK_DATA_OTHER = 4
};

enum {
    GDK_XREF_TO = 0,
    GDK_XREF_FROM = 1
};

enum {
    GDK_XREF_CALL = 0,
    GDK_XREF_JUMP = 1,
    GDK_XREF_READ = 2,
    GDK_XREF_WRITE = 3,
    GDK_XREF_ADDRESS_DATA = 4,
    GDK_XREF_UNKNOWN = 5
};

enum {
    GDK_CFG_CALL = 0,
    GDK_CFG_FALL_THROUGH = 1,
    GDK_CFG_CONDITIONAL_BRANCH = 2,
    GDK_CFG_UNCONDITIONAL_BRANCH = 3,
    GDK_CFG_INDIRECT_BRANCH = 4,
    GDK_CFG_RETURN = 5
};

enum {
    GDK_DECOMPILE_STATE_MACHINE_IRREDUCIBLE = 1u << 0,
    GDK_DECOMPILE_SHOW_MED_IL_HEADER = 1u << 1,
    GDK_DECOMPILE_SHOW_HIGH_IL_VARIABLE_COMMENTS = 1u << 2,
    GDK_DECOMPILE_OMIT_DOWNCASTS = 1u << 3,
    GDK_DECOMPILE_OMIT_WIDENING_CASTS = 1u << 4,
    GDK_DECOMPILE_OMIT_POINTER_CASTS = 1u << 5,
    GDK_DECOMPILE_BEAUTIFY = 1u << 6,
    GDK_DECOMPILE_CFG_GRAPH = 1u << 7,
    GDK_DECOMPILE_RAW_IL = 1u << 8
};

typedef uint32_t GdkDataDirKind;
enum {
    GDK_DATA_DIR_ROOT = 0,
    GDK_DATA_DIR_CONFIG = 1,
    GDK_DATA_DIR_PROJECTS = 2,
    GDK_DATA_DIR_LICENSES = 3,
    GDK_DATA_DIR_PLUGINS = 4,
    GDK_DATA_DIR_SYMBOLS = 5,
    GDK_DATA_DIR_CACHE = 6,
    GDK_DATA_DIR_LOGS = 7
};

typedef struct GdkImage GdkImage;
typedef struct GdkSections GdkSections;
typedef struct GdkFunctions GdkFunctions;
typedef struct GdkDataFindings GdkDataFindings;
typedef struct GdkXrefs GdkXrefs;
typedef struct GdkDisassembly GdkDisassembly;
typedef struct GdkDecompilation GdkDecompilation;
typedef struct GdkBuffer GdkBuffer;

typedef struct { const uint8_t *data; size_t length; } GdkBytes;
typedef struct { uint32_t offset; uint32_t length; } GdkSpan;

typedef struct {
    uint32_t threads;
    uint32_t max_functions;
    uint64_t timeout_secs;
    uint32_t flags;
} GdkAnalysisOptions;

typedef struct {
    uint64_t image_base;
    uint64_t entry_point;
    uint8_t has_entry_point;
    uint8_t bitness;
    GdkArchitecture architecture;
    uint64_t function_count;
    uint64_t section_count;
    uint64_t data_finding_count;
} GdkImageSummary;

typedef struct {
    uint64_t va;
    uint64_t virtual_size;
    uint64_t raw_offset;
    uint64_t raw_size;
    uint32_t flags;
    GdkSpan name;
} GdkSectionRecord;

typedef struct {
    const GdkSectionRecord *items;
    size_t count;
    const uint8_t *arena;
    size_t arena_len;
} GdkSectionsData;

typedef struct {
    uint64_t address;
    uint64_t size;
    GdkSpan name;
    uint32_t flags;
} GdkFunctionRecord;

typedef struct {
    const GdkFunctionRecord *items;
    size_t count;
    const uint8_t *arena;
    size_t arena_len;
} GdkFunctionsData;

typedef struct {
    uint64_t address;
    uint64_t size;
    uint64_t target;
    uint8_t has_target;
    uint32_t kind;
    GdkSpan name;
    GdkSpan value;
    GdkSpan encoding;
} GdkDataFindingRecord;

typedef struct {
    const GdkDataFindingRecord *items;
    size_t count;
    const uint8_t *arena;
    size_t arena_len;
} GdkDataFindingsData;

typedef struct {
    uint64_t source_va;
    uint64_t target_va;
    uint64_t containing_function_va;
    uint8_t has_containing_function;
    uint8_t direction;
    uint32_t kind;
} GdkXrefRecord;

typedef struct {
    const GdkXrefRecord *items;
    size_t count;
} GdkXrefsData;

typedef struct {
    uint64_t address;
    GdkSpan bytes;
    GdkSpan mnemonic;
    GdkSpan operands;
    uint32_t flags;
} GdkInstructionRecord;

typedef struct {
    uint64_t address;
    uint64_t end;
    uint32_t edge_start;
    uint32_t edge_count;
} GdkCfgBlockRecord;

typedef struct {
    uint64_t target;
    uint8_t has_target;
    uint32_t kind;
} GdkCfgEdgeRecord;

typedef struct {
    uint64_t function_address;
    const GdkInstructionRecord *instructions;
    size_t instruction_count;
    const GdkCfgBlockRecord *blocks;
    size_t block_count;
    const GdkCfgEdgeRecord *edges;
    size_t edge_count;
    const uint8_t *arena;
    size_t arena_len;
} GdkDisassemblyData;

typedef struct {
    GdkBytes function_name;
    uint32_t flags;
} GdkDecompileOptions;

typedef struct {
    uint64_t address;
    uint8_t has_address;
    uint32_t token_start;
    uint32_t token_count;
    GdkSpan text;
} GdkCodeLineRecord;

typedef struct {
    uint32_t kind;
    GdkSpan text;
    uint64_t target_address;
    uint8_t has_target_address;
} GdkCodeTokenRecord;

typedef struct {
    const GdkCodeLineRecord *lines;
    size_t line_count;
    const GdkCodeTokenRecord *tokens;
    size_t token_count;
    GdkSpan signature;
    const uint8_t *arena;
    size_t arena_len;
} GdkDecompilationData;

enum {
    GDK_CPP_XREF_BASE = 1,
    GDK_CPP_XREF_DERIVED = 2,
    GDK_CPP_XREF_OVERRIDES = 3,
    GDK_CPP_XREF_OVERRIDDEN_BY = 4
};

typedef struct {
    GdkSpan subject;
    GdkSpan name;
    uint64_t subject_address;
    uint64_t target_address;
    /* One of GDK_CPP_XREF_* */
    uint32_t kind;
} GdkCppXrefRecord;

typedef struct {
    const GdkSpan *token_contexts;
    size_t token_count;
    const GdkCppXrefRecord *xrefs;
    size_t xref_count;
    /* Spans index the address array in units of addresses. */
    const GdkSpan *line_address_spans;
    size_t line_count;
    const uint64_t *addresses;
    size_t address_count;
} GdkCppNavigationData;

typedef void (*GdkProgressCallback)(
    GdkBytes phase,
    uint64_t completed,
    uint64_t total,
    GdkBytes unit,
    void *context
);

/* Lifecycle, licensing & data directories */
uint32_t gdk_backend_abi_version(void);
GdkStatus gdk_backend_initialize(void);
GdkStatus gdk_backend_check_license(void);
GdkStatus gdk_backend_initialize_license(GdkBytes path);
GdkStatus gdk_backend_set_host_license(GdkBytes license);
GdkStatus gdk_backend_initialize_license_from_env(void);
GdkStatus gdk_backend_import_license(GdkBytes path);
GdkStatus gdk_backend_load_cached_license(void);
GdkStatus gdk_backend_license_info(GdkBuffer **out_buffer);
GdkStatus gdk_backend_ensure_data_layout(void);
GdkStatus gdk_backend_get_data_dir(GdkDataDirKind kind, GdkBuffer **out_buffer);
GdkStatus gdk_backend_set_data_dir(GdkBytes path, GdkBuffer **out_buffer);
GdkStatus gdk_backend_configure(GdkBytes config_json);
GdkStatus gdk_backend_get_config(GdkBuffer **out_buffer);

/* Image lifecycle & analysis */
GdkStatus gdk_image_open(GdkBytes path, GdkImage **out_image);
GdkStatus gdk_image_from_memory(GdkBytes bytes, GdkImage **out_image);
void gdk_image_free(GdkImage *image);
GdkStatus gdk_image_analyze(
    GdkImage *image,
    const GdkAnalysisOptions *options,
    GdkProgressCallback progress,
    void *progress_context
);
GdkStatus gdk_image_analyze_sections(
    GdkImage *image,
    GdkBytes sections_json,
    const GdkAnalysisOptions *options,
    GdkProgressCallback progress,
    void *progress_context
);
GdkStatus gdk_image_analyze_section(
    GdkImage *image,
    GdkBytes section_json,
    const GdkAnalysisOptions *options,
    GdkProgressCallback progress,
    void *progress_context
);
GdkStatus gdk_image_summary(const GdkImage *image, GdkImageSummary *out_summary);

/* Flat-slab metadata queries */
GdkStatus gdk_image_sections(const GdkImage *image, GdkSections **out_sections);
GdkSectionsData gdk_sections_data(const GdkSections *sections);
void gdk_sections_free(GdkSections *sections);

GdkStatus gdk_image_functions(const GdkImage *image, GdkFunctions **out_functions);
GdkFunctionsData gdk_functions_data(const GdkFunctions *functions);
void gdk_functions_free(GdkFunctions *functions);

GdkStatus gdk_image_data_findings(const GdkImage *image, GdkDataFindings **out_findings);
GdkDataFindingsData gdk_data_findings_data(const GdkDataFindings *findings);
void gdk_data_findings_free(GdkDataFindings *findings);

GdkStatus gdk_image_xrefs(const GdkImage *image, uint64_t address, uint32_t limit, GdkXrefs **out_xrefs);
GdkXrefsData gdk_xrefs_data(const GdkXrefs *xrefs);
void gdk_xrefs_free(GdkXrefs *xrefs);

/* Disassembly & CFG */
GdkStatus gdk_image_disassemble_function(
    const GdkImage *image,
    uint64_t address,
    GdkDisassembly **out_disasm
);
GdkDisassemblyData gdk_disassembly_data(const GdkDisassembly *disasm);
void gdk_disassembly_free(GdkDisassembly *disasm);

/* Decompilation & IL */
GdkStatus gdk_image_decompile_function(
    const GdkImage *image,
    uint64_t address,
    GdkILTier tier,
    const GdkDecompileOptions *options,
    GdkDecompilation **out_decomp
);
GdkDecompilationData gdk_decompilation_data(const GdkDecompilation *decomp);
GdkCppNavigationData gdk_decompilation_cpp_navigation(const GdkDecompilation *decomp);
GdkStatus gdk_decompilation_diagnostics(const GdkDecompilation *decomp, GdkBuffer **out_buffer);
void gdk_decompilation_free(GdkDecompilation *decomp);
GdkStatus gdk_image_high_il_snapshot(
    const GdkImage *image,
    uint64_t address,
    const GdkDecompileOptions *options,
    GdkBuffer **out_buffer
);

/* Utilities */
GdkStatus gdk_demangle(GdkBytes name, GdkBuffer **out_buffer);
GdkBytes gdk_buffer_data(const GdkBuffer *buffer);
void gdk_buffer_free(GdkBuffer *buffer);

/* Headless Plugin Host */
typedef struct GdkPluginHost GdkPluginHost;
GdkStatus gdk_plugin_host_new(GdkBytes search_dirs_json, GdkBytes state_dir, GdkPluginHost **out_host);
void gdk_plugin_host_free(GdkPluginHost *host);
GdkStatus gdk_plugin_host_discover(GdkPluginHost *host, GdkBuffer **out_buffer);
GdkStatus gdk_plugin_host_load_dir(GdkPluginHost *host, GdkBytes dir, GdkBuffer **out_buffer);
GdkStatus gdk_plugin_host_load_manifest(GdkPluginHost *host, GdkBytes path, GdkBuffer **out_buffer);
GdkStatus gdk_plugin_host_load_bytes(
    GdkPluginHost *host,
    GdkBytes manifest_json,
    GdkBytes payload,
    GdkBuffer **out_buffer
);
GdkStatus gdk_plugin_host_call(
    GdkPluginHost *host,
    GdkBytes plugin_id,
    GdkBytes function_name,
    GdkBytes args_json,
    GdkBytes context_json,
    const GdkImage *image,
    GdkBuffer **out_buffer
);
GdkStatus gdk_plugin_host_dispatch(
    GdkPluginHost *host,
    GdkBytes plugin_id,
    GdkBytes invocation_json,
    GdkBuffer **out_buffer
);
GdkStatus gdk_plugin_host_dispatch_on_image(
    GdkPluginHost *host,
    GdkBytes plugin_id,
    GdkBytes invocation_json,
    const GdkImage *image,
    GdkBuffer **out_buffer
);
GdkStatus gdk_plugin_host_unload(GdkPluginHost *host, GdkBytes plugin_id, GdkBytes context_json);
GdkStatus gdk_plugin_host_state(GdkPluginHost *host, GdkBytes plugin_id, GdkBuffer **out_buffer);

/* Headless MCP Server */
typedef struct GdkMcpServer GdkMcpServer;
GdkStatus gdk_mcp_server_new(GdkBytes settings_json, GdkMcpServer **out_server);
void gdk_mcp_server_free(GdkMcpServer *server);
GdkStatus gdk_mcp_server_start(GdkMcpServer *server);
GdkStatus gdk_mcp_server_stop(GdkMcpServer *server);
GdkStatus gdk_mcp_server_update_settings(GdkMcpServer *server, GdkBytes settings_json);
GdkStatus gdk_mcp_server_attach_plugin_host(GdkMcpServer *server, GdkPluginHost *plugin_host);
GdkStatus gdk_mcp_server_set_workspace(
    GdkMcpServer *server,
    const GdkImage *image,
    GdkBytes annotations_json
);
GdkStatus gdk_mcp_server_status(GdkMcpServer *server, GdkBuffer **out_buffer);
GdkStatus gdk_mcp_server_tools(GdkMcpServer *server, GdkBuffer **out_buffer);
GdkStatus gdk_mcp_server_call_log(GdkMcpServer *server, GdkBuffer **out_buffer);
GdkStatus gdk_mcp_server_call_tool(
    GdkMcpServer *server,
    GdkBytes name,
    GdkBytes args_json,
    GdkBuffer **out_buffer
);

/* Live Process, Memory, Module & Pointer-Chain Runtime API */
GdkStatus gdk_runtime_call(GdkBytes method, GdkBytes args_json, GdkBuffer **out_buffer);
GdkStatus gdk_runtime_read_memory(
    uint32_t pid,
    uint64_t address,
    size_t size,
    GdkBuffer **out_buffer
);

/* External Symbol, Struct, Namespace & Class Hierarchy Ingestion API */
GdkStatus gdk_image_apply_external_symbols(
    GdkImage *image,
    GdkBytes batch_json,
    GdkBytes options_json,
    GdkBuffer **out_buffer
);
GdkStatus gdk_image_revert_external_symbols(
    GdkImage *image,
    GdkBytes provider_id,
    GdkBytes affected_rvas_json,
    GdkBuffer **out_buffer
);
GdkStatus gdk_workspace_apply_external_symbols(
    GdkBytes binary_id,
    GdkBytes batch_json,
    GdkBytes options_json,
    GdkBuffer **out_buffer
);
GdkStatus gdk_workspace_revert_external_symbols(
    GdkBytes binary_id,
    GdkBytes provider_id,
    GdkBytes affected_rvas_json,
    GdkBuffer **out_buffer
);

/* Workspace Binaries, Plugin Data, Binary Attachments & Symbol Servers API */
GdkStatus gdk_workspace_call(GdkBytes method, GdkBytes args_json, GdkBuffer **out_buffer);

/* Managed (.NET / CLR) Metadata Analysis API */
GdkStatus gdk_managed_call(GdkBytes method, GdkBytes args_json, GdkBuffer **out_buffer);

/* Native Plugin Host Services Callback VTable (ABI v1) */
#define GDK_PLUGIN_HOST_VTABLE_VERSION 1

typedef GdkStatus (*GdkPluginHostInvokeFn)(
    void *user_data,
    GdkBytes method,
    GdkBytes args_json,
    uint8_t **out_data,
    size_t *out_len
);

typedef void (*GdkPluginHostFreeFn)(
    void *user_data,
    uint8_t *data,
    size_t len
);

typedef struct {
    uint32_t abi_version;
    void *user_data;
    GdkPluginHostInvokeFn invoke;
    GdkPluginHostFreeFn free_buffer;
} GdkPluginHostVTable;

/* Optional native plugin export invoked by the host right after loading. */
/* GdkStatus gdk_plugin_init_host_v1(const GdkPluginHostVTable *host); */

#ifdef __cplusplus
}
#endif
#endif
