#include <dispatch/dispatch.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

/*
 * The reader surface of Apple's private ktrace framework is deliberately
 * kept behind this tiny adapter.  The graph core never depends on it, so a
 * Linux perf/eBPF or Windows ETW adapter can emit the same atr_event records.
 */
typedef void *ktrace_session_t;
typedef void *ktrace_file_t;

typedef struct {
    uint64_t timestamp;
    uint64_t args[4];
    uint64_t thread_id;
    uint32_t debug_id;
    uint32_t cpu_id;
    int64_t walltime_seconds;
    uint32_t walltime_microseconds;
    uint32_t _padding;
    const char *event_name;
    const char *process_name;
    int32_t process_id;
    uint32_t _tail_padding;
} ktrace_event_t;

_Static_assert(sizeof(ktrace_event_t) == 96,
               "unexpected ktrace event ABI layout");

typedef struct {
    uint64_t timestamp_ns;
    uint64_t args[4];
    uint64_t thread_id;
    uint32_t debug_id;
    uint32_t cpu_id;
    int32_t process_id;
    const char *process_name;
    const char *thread_name;
} atr_event_t;

typedef int (*atr_event_callback_t)(void *context, const atr_event_t *event);

typedef struct {
    uint64_t thread_id;
    uint64_t address;
    int32_t process_id;
    uint32_t _padding;
} atr_symbol_request_t;

_Static_assert(sizeof(atr_symbol_request_t) == 24,
               "unexpected symbol request ABI layout");

typedef int (*atr_symbol_callback_t)(void *context, uint64_t index,
                                     const char *description);

/*
 * ktrace's UUID-offset value is returned by value.  The private ABI used by
 * the macOS 26 ktrace tool is ten 64-bit words; keeping the type opaque here
 * avoids leaking that private representation into Rust.
 */
typedef struct {
    uint64_t opaque[10];
} ktrace_uuid_offset_t;

extern ktrace_session_t ktrace_session_create(void);
extern void ktrace_session_destroy(ktrace_session_t session);
extern ktrace_file_t ktrace_file_open(const char *path, bool writable);
extern void ktrace_file_close(ktrace_file_t file);
extern int ktrace_set_ktrace_file(ktrace_session_t session, ktrace_file_t file,
                                 bool take_ownership);
extern int ktrace_events_all(ktrace_session_t session,
                             void (^callback)(const ktrace_event_t *event));
extern void ktrace_set_completion_handler(ktrace_session_t session,
                                          void (^handler)(void));
extern int ktrace_start(ktrace_session_t session, dispatch_queue_t queue);
extern int ktrace_convert_timestamp_to_nanoseconds(ktrace_session_t session,
                                                   uint64_t timestamp,
                                                   uint64_t *nanoseconds);
extern const char *ktrace_get_name_for_thread(ktrace_session_t session,
                                              uint64_t thread_id)
    __attribute__((weak_import));
extern void *ktrace_create_dsym_search_configuration(void *configuration);
extern void ktrace_set_uuid_map_enabled(ktrace_session_t session, bool enabled);
extern void ktrace_dsym_search_configuration_add_dstroot_path(
    void *configuration, const char *path);
extern void ktrace_dsym_search_configuration_add_recursive_search_path(
    void *configuration, const char *path);
extern void ktrace_dsym_search_configuration_set_use_debugsymbols_defaults(
    void *configuration, bool enabled);
extern void ktrace_enable_symbolication(ktrace_session_t session,
                                        void *symbolicator,
                                        void *configuration);
extern ktrace_uuid_offset_t ktrace_get_uuid_offset_for_thread_address(
    ktrace_session_t session, uint64_t thread_id, uint64_t address);
extern ktrace_uuid_offset_t ktrace_get_uuid_offset_for_pid_address(
    ktrace_session_t session, int32_t process_id, uint64_t address);
extern const char *ktrace_describe_uuid_offset(
    ktrace_session_t session, const ktrace_uuid_offset_t *offset);

int atr_macos_read_trace(const char *path, atr_event_callback_t callback,
                         void *context) {
    if (path == NULL || callback == NULL) {
        return 22; /* EINVAL */
    }

    ktrace_file_t file = ktrace_file_open(path, false);
    if (file == NULL) {
        return 2; /* ENOENT, or an unreadable/invalid trace */
    }

    ktrace_session_t session = ktrace_session_create();
    if (session == NULL) {
        ktrace_file_close(file);
        return 12; /* ENOMEM */
    }

    int error = ktrace_set_ktrace_file(session, file, true);
    if (error != 0) {
        ktrace_session_destroy(session);
        ktrace_file_close(file);
        return error;
    }

    __block int callback_error = 0;
    error = ktrace_events_all(session, ^(const ktrace_event_t *source) {
        if (callback_error != 0) {
            return;
        }
        uint64_t timestamp_ns = source->timestamp;
        (void)ktrace_convert_timestamp_to_nanoseconds(
            session, source->timestamp, &timestamp_ns);
        const char *thread_name = NULL;
        if (ktrace_get_name_for_thread != NULL) {
            thread_name =
                ktrace_get_name_for_thread(session, source->thread_id);
        }
        atr_event_t event = {
            .timestamp_ns = timestamp_ns,
            .args = {source->args[0], source->args[1], source->args[2],
                     source->args[3]},
            .thread_id = source->thread_id,
            .debug_id = source->debug_id,
            .cpu_id = source->cpu_id,
            .process_id = source->process_id,
            .process_name = source->process_name,
            .thread_name = thread_name,
        };
        callback_error = callback(context, &event);
    });

    if (error == 0) {
        dispatch_semaphore_t finished = dispatch_semaphore_create(0);
        ktrace_set_completion_handler(session, ^{
            dispatch_semaphore_signal(finished);
        });
        dispatch_queue_t queue = dispatch_queue_create(
            "dev.perfscan.ktrace-reader", DISPATCH_QUEUE_SERIAL);
        error = ktrace_start(session, queue);
        if (error == 0) {
            dispatch_semaphore_wait(finished, DISPATCH_TIME_FOREVER);
        }
        dispatch_release(queue);
        dispatch_release(finished);
    }

    /* set_ktrace_file(..., true) transfers ownership to the session. */
    ktrace_session_destroy(session);
    return error != 0 ? error : callback_error;
}

int atr_macos_symbolicate_trace(const char *path,
                                const atr_symbol_request_t *requests,
                                uint64_t request_count,
                                atr_symbol_callback_t callback,
                                void *context) {
    if (path == NULL || requests == NULL || callback == NULL) {
        return 22; /* EINVAL */
    }
    if (request_count == 0) {
        return 0;
    }

    ktrace_file_t file = ktrace_file_open(path, false);
    if (file == NULL) {
        return 2;
    }
    ktrace_session_t session = ktrace_session_create();
    if (session == NULL) {
        ktrace_file_close(file);
        return 12;
    }

    int error = ktrace_set_ktrace_file(session, file, true);
    if (error != 0) {
        ktrace_session_destroy(session);
        ktrace_file_close(file);
        return error;
    }

    /* UUID/process events are ignored unless their prepass is enabled. */
    ktrace_set_uuid_map_enabled(session, true);
    void *configuration = ktrace_create_dsym_search_configuration(NULL);
    if (configuration != NULL) {
        ktrace_dsym_search_configuration_set_use_debugsymbols_defaults(
            configuration, true);
        ktrace_dsym_search_configuration_add_dstroot_path(configuration, "/");
        /* Keep local-image discovery bounded by the caller's chosen cwd. */
        ktrace_dsym_search_configuration_add_recursive_search_path(
            configuration, ".");
        ktrace_enable_symbolication(session, NULL, configuration);
    }

    /* Reading all records populates the trace's thread and UUID maps. */
    error = ktrace_events_all(session, ^(const ktrace_event_t *source) {
        (void)source;
    });
    if (error == 0) {
        __block int callback_error = 0;
        dispatch_semaphore_t finished = dispatch_semaphore_create(0);
        ktrace_set_completion_handler(session, ^{
            for (uint64_t index = 0;
                 index < request_count && callback_error == 0; index++) {
                ktrace_uuid_offset_t offset =
                    ktrace_get_uuid_offset_for_thread_address(
                        session, requests[index].thread_id,
                        requests[index].address);
                const char *description =
                    ktrace_describe_uuid_offset(session, &offset);
                if (description == NULL) {
                    offset = ktrace_get_uuid_offset_for_pid_address(
                        session, requests[index].process_id,
                        requests[index].address);
                    description =
                        ktrace_describe_uuid_offset(session, &offset);
                }
                if (description == NULL) {
                    /* Kernel images live in pid 0's address space. */
                    offset = ktrace_get_uuid_offset_for_pid_address(
                        session, 0, requests[index].address);
                    description =
                        ktrace_describe_uuid_offset(session, &offset);
                }
                if (description != NULL) {
                    callback_error = callback(context, index, description);
                }
            }
            dispatch_semaphore_signal(finished);
        });
        dispatch_queue_t queue = dispatch_queue_create(
            "dev.perfscan.ktrace-symbolicator", DISPATCH_QUEUE_SERIAL);
        error = ktrace_start(session, queue);
        if (error == 0) {
            dispatch_semaphore_wait(finished, DISPATCH_TIME_FOREVER);
        }
        dispatch_release(queue);
        dispatch_release(finished);
        if (error == 0) {
            error = callback_error;
        }
    }

    ktrace_session_destroy(session);
    return error;
}
