/* GDK Debugger Engine Plugin C ABI v1
 *
 * Export `gdk_debugger_engine_abi_version` and `gdk_debugger_engine_vtable_v1`
 * from a native plugin shared library declared with `"runtime": "native"` in
 * `plugin.json`.
 */

#ifndef GDK_DEBUGGER_ENGINE_H
#define GDK_DEBUGGER_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GDK_DEBUGGER_ENGINE_ABI_VERSION 1u

#define GDK_DBG_MEMORY_SPACE_VIRTUAL 0u
#define GDK_DBG_MEMORY_SPACE_PHYSICAL 1u

#define GDK_DBG_STATUS_OK 0
#define GDK_DBG_STATUS_INVALID_ARGUMENT (-1)
#define GDK_DBG_STATUS_UNSUPPORTED (-2)
#define GDK_DBG_STATUS_NOT_ATTACHED (-3)
#define GDK_DBG_STATUS_ALREADY_ATTACHED (-4)
#define GDK_DBG_STATUS_PERMISSION_DENIED (-5)
#define GDK_DBG_STATUS_NOT_FOUND (-6)
#define GDK_DBG_STATUS_TIMEOUT (-7)
#define GDK_DBG_STATUS_TARGET_RUNNING (-8)
#define GDK_DBG_STATUS_TARGET_EXITED (-9)
#define GDK_DBG_STATUS_ENGINE_UNAVAILABLE (-10)
#define GDK_DBG_STATUS_IO (-11)
#define GDK_DBG_STATUS_INTERNAL (-12)

typedef struct GdkDebugByteSink {
    void *user_data;
    int32_t (*write)(void *user_data, const uint8_t *data, size_t len);
} GdkDebugByteSink;

typedef struct GdkDebugEventCallbacks {
    uint32_t abi_version;
    size_t struct_size;
    void *user_data;
    void (*emit_event)(void *user_data, const uint8_t *data, size_t len);
    void (*emit_output)(void *user_data, const uint8_t *data, size_t len);
    void (*log)(void *user_data, uint32_t level, const uint8_t *data, size_t len);
} GdkDebugEventCallbacks;

typedef int32_t (*GdkDebugReadMemoryFn)(
    void *session,
    uint32_t address_space,
    uint64_t address,
    uint8_t *buffer,
    size_t size,
    size_t *bytes_read,
    GdkDebugByteSink *err_sink
);

typedef int32_t (*GdkDebugWriteMemoryFn)(
    void *session,
    uint32_t address_space,
    uint64_t address,
    const uint8_t *buffer,
    size_t size,
    size_t *bytes_written,
    GdkDebugByteSink *err_sink
);

typedef struct GdkDebugEngineVTable {
    uint32_t abi_version;
    size_t vtable_size;
    void *(*create_engine)(GdkDebugByteSink *err_sink);
    void (*destroy_engine)(void *engine);
    int32_t (*metadata)(
        void *engine,
        GdkDebugByteSink *out_sink,
        GdkDebugByteSink *err_sink
    );
    int32_t (*connect)(
        void *engine,
        const uint8_t *target_json,
        size_t target_len,
        const GdkDebugEventCallbacks *callbacks,
        void **out_session,
        GdkDebugByteSink *err_sink
    );
    void (*destroy_session)(void *session);
    int32_t (*dispatch_session)(
        void *session,
        const uint8_t *command_json,
        size_t command_len,
        GdkDebugByteSink *out_sink,
        GdkDebugByteSink *err_sink
    );
    GdkDebugReadMemoryFn read_memory;
    GdkDebugWriteMemoryFn write_memory;
} GdkDebugEngineVTable;

/* Required symbols exported by native debugger engine plugins:
 *   uint32_t gdk_debugger_engine_abi_version(void);
 *   const GdkDebugEngineVTable *gdk_debugger_engine_vtable_v1(void);
 */

#ifdef __cplusplus
}
#endif

#endif /* GDK_DEBUGGER_ENGINE_H */
