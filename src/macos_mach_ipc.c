#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * Minimal bidirectional Mach-port transport used only by perfscan-lab.
 *
 * A listener publishes one receive port in the caller's bootstrap namespace.
 * Connecting peers exchange dedicated receive rights in complex Mach messages,
 * then send the lab's small command and response payloads directly over those
 * ports.  The lab intentionally uses raw Mach messages instead of XPC so its
 * native IPC boundary remains small and auditable.
 */

enum {
    ATR_MACH_CONNECT = 0x50534601,
    ATR_MACH_ACCEPT = 0x50534602,
    ATR_MACH_DATA = 0x50534603,
    ATR_MACH_CLOSE = 0x50534604,
    ATR_MACH_MAX_PAYLOAD = 4096,
};

typedef struct {
    mach_port_t receive_port;
    char service_name[BOOTSTRAP_MAX_NAME_LEN];
} atr_mach_listener_t;

typedef struct {
    mach_port_t receive_port;
    mach_port_t send_port;
} atr_mach_stream_t;

typedef struct {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t port;
} atr_port_message_t;

typedef struct {
    mach_msg_header_t header;
    uint32_t length;
    uint8_t payload[ATR_MACH_MAX_PAYLOAD];
} atr_data_message_t;

typedef struct {
    atr_port_message_t message;
    mach_msg_max_trailer_t trailer;
} atr_received_port_message_t;

typedef struct {
    atr_data_message_t message;
    mach_msg_max_trailer_t trailer;
} atr_received_data_message_t;

static kern_return_t atr_allocate_receive(mach_port_t *port) {
    return mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, port);
}

static void atr_destroy_receive(mach_port_t port) {
    if (MACH_PORT_VALID(port)) {
        (void)mach_port_mod_refs(mach_task_self(), port,
                                 MACH_PORT_RIGHT_RECEIVE, -1);
    }
}

static void atr_release_send(mach_port_t port) {
    if (MACH_PORT_VALID(port)) {
        (void)mach_port_deallocate(mach_task_self(), port);
    }
}

static kern_return_t atr_send_port(mach_port_t remote, mach_port_t receive,
                                   mach_msg_id_t id,
                                   mach_msg_type_name_t remote_disposition) {
    atr_port_message_t message = {0};
    message.header.msgh_bits =
        MACH_MSGH_BITS(remote_disposition, 0) | MACH_MSGH_BITS_COMPLEX;
    message.header.msgh_size = (mach_msg_size_t)sizeof(message);
    message.header.msgh_remote_port = remote;
    message.header.msgh_id = id;
    message.body.msgh_descriptor_count = 1;
    message.port.name = receive;
    message.port.disposition = MACH_MSG_TYPE_MAKE_SEND;
    message.port.type = MACH_MSG_PORT_DESCRIPTOR;
    return mach_msg(&message.header, MACH_SEND_MSG, message.header.msgh_size, 0,
                    MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
}

static kern_return_t atr_receive_port(mach_port_t receive,
                                      atr_port_message_t *message) {
    atr_received_port_message_t incoming = {0};
    kern_return_t error =
        mach_msg(&incoming.message.header, MACH_RCV_MSG, 0,
                 (mach_msg_size_t)sizeof(incoming), receive,
                 MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    if (error == KERN_SUCCESS) {
        *message = incoming.message;
    }
    return error;
}

int atr_mach_listener_bind(const char *role, char *address,
                           size_t address_capacity, void **result) {
    if (role == NULL || address == NULL || address_capacity == 0 ||
        result == NULL) {
        return KERN_INVALID_ARGUMENT;
    }
    *result = NULL;
    atr_mach_listener_t *listener = calloc(1, sizeof(*listener));
    if (listener == NULL) {
        return KERN_RESOURCE_SHORTAGE;
    }
    int length = snprintf(listener->service_name, sizeof(listener->service_name),
                          "dev.perfscan.lab.%d.%s", getpid(), role);
    if (length < 0 || (size_t)length >= sizeof(listener->service_name) ||
        (size_t)length + 1 > address_capacity) {
        free(listener);
        return KERN_INVALID_ARGUMENT;
    }

    kern_return_t error = atr_allocate_receive(&listener->receive_port);
    if (error != KERN_SUCCESS) {
        free(listener);
        return error;
    }
    error = mach_port_insert_right(mach_task_self(), listener->receive_port,
                                   listener->receive_port,
                                   MACH_MSG_TYPE_MAKE_SEND);
    if (error == KERN_SUCCESS) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        error = bootstrap_register(bootstrap_port, listener->service_name,
                                   listener->receive_port);
#pragma clang diagnostic pop
    }
    /* bootstrap_register copied the send right; retain only the receive right. */
    atr_release_send(listener->receive_port);
    if (error != KERN_SUCCESS) {
        atr_destroy_receive(listener->receive_port);
        free(listener);
        return error;
    }

    memcpy(address, listener->service_name, (size_t)length + 1);
    *result = listener;
    return KERN_SUCCESS;
}

int atr_mach_listener_accept(void *opaque_listener, void **result) {
    if (opaque_listener == NULL || result == NULL) {
        return KERN_INVALID_ARGUMENT;
    }
    *result = NULL;
    atr_mach_listener_t *listener = opaque_listener;
    atr_port_message_t request = {0};
    kern_return_t error = atr_receive_port(listener->receive_port, &request);
    if (error != KERN_SUCCESS) {
        return error;
    }
    if (request.header.msgh_id != ATR_MACH_CONNECT ||
        !(request.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) ||
        request.body.msgh_descriptor_count != 1 ||
        request.port.type != MACH_MSG_PORT_DESCRIPTOR ||
        !MACH_PORT_VALID(request.port.name) ||
        !MACH_PORT_VALID(request.header.msgh_remote_port)) {
        atr_release_send(request.port.name);
        atr_release_send(request.header.msgh_remote_port);
        return KERN_INVALID_ARGUMENT;
    }

    atr_mach_stream_t *stream = calloc(1, sizeof(*stream));
    if (stream == NULL) {
        atr_release_send(request.port.name);
        atr_release_send(request.header.msgh_remote_port);
        return KERN_RESOURCE_SHORTAGE;
    }
    stream->send_port = request.port.name;
    error = atr_allocate_receive(&stream->receive_port);
    if (error == KERN_SUCCESS) {
        error = atr_send_port(request.header.msgh_remote_port,
                              stream->receive_port, ATR_MACH_ACCEPT,
                              MACH_MSG_TYPE_MOVE_SEND_ONCE);
    }
    if (error != KERN_SUCCESS) {
        atr_destroy_receive(stream->receive_port);
        atr_release_send(stream->send_port);
        atr_release_send(request.header.msgh_remote_port);
        free(stream);
        return error;
    }
    *result = stream;
    return KERN_SUCCESS;
}

void atr_mach_listener_destroy(void *opaque_listener) {
    if (opaque_listener == NULL) {
        return;
    }
    atr_mach_listener_t *listener = opaque_listener;
    atr_destroy_receive(listener->receive_port);
    free(listener);
}

int atr_mach_stream_connect(const char *address, void **result) {
    if (address == NULL || result == NULL) {
        return KERN_INVALID_ARGUMENT;
    }
    *result = NULL;
    mach_port_t listener_port = MACH_PORT_NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    kern_return_t error =
        bootstrap_look_up(bootstrap_port, (char *)address, &listener_port);
#pragma clang diagnostic pop
    if (error != KERN_SUCCESS) {
        return error;
    }

    atr_mach_stream_t *stream = calloc(1, sizeof(*stream));
    if (stream == NULL) {
        atr_release_send(listener_port);
        return KERN_RESOURCE_SHORTAGE;
    }
    error = atr_allocate_receive(&stream->receive_port);
    if (error != KERN_SUCCESS) {
        atr_release_send(listener_port);
        free(stream);
        return error;
    }

    atr_port_message_t request = {0};
    request.header.msgh_bits =
        MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE) |
        MACH_MSGH_BITS_COMPLEX;
    request.header.msgh_size = (mach_msg_size_t)sizeof(request);
    request.header.msgh_remote_port = listener_port;
    request.header.msgh_local_port = stream->receive_port;
    request.header.msgh_id = ATR_MACH_CONNECT;
    request.body.msgh_descriptor_count = 1;
    request.port.name = stream->receive_port;
    request.port.disposition = MACH_MSG_TYPE_MAKE_SEND;
    request.port.type = MACH_MSG_PORT_DESCRIPTOR;
    error = mach_msg(&request.header, MACH_SEND_MSG, request.header.msgh_size, 0,
                     MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    atr_release_send(listener_port);
    if (error == KERN_SUCCESS) {
        atr_port_message_t response = {0};
        error = atr_receive_port(stream->receive_port, &response);
        if (error == KERN_SUCCESS &&
            (response.header.msgh_id != ATR_MACH_ACCEPT ||
             !(response.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) ||
             response.body.msgh_descriptor_count != 1 ||
             response.port.type != MACH_MSG_PORT_DESCRIPTOR ||
             !MACH_PORT_VALID(response.port.name))) {
            atr_release_send(response.port.name);
            error = KERN_INVALID_ARGUMENT;
        }
        if (error == KERN_SUCCESS) {
            stream->send_port = response.port.name;
        }
    }
    if (error != KERN_SUCCESS) {
        atr_destroy_receive(stream->receive_port);
        free(stream);
        return error;
    }
    *result = stream;
    return KERN_SUCCESS;
}

int atr_mach_stream_send(void *opaque_stream, const uint8_t *bytes,
                         size_t length) {
    if (opaque_stream == NULL || bytes == NULL || length == 0 ||
        length > ATR_MACH_MAX_PAYLOAD) {
        return KERN_INVALID_ARGUMENT;
    }
    atr_mach_stream_t *stream = opaque_stream;
    atr_data_message_t message = {0};
    message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    message.header.msgh_size = round_msg(
        (mach_msg_size_t)(offsetof(atr_data_message_t, payload) + length));
    message.header.msgh_remote_port = stream->send_port;
    message.header.msgh_id = ATR_MACH_DATA;
    message.length = (uint32_t)length;
    memcpy(message.payload, bytes, length);
    return mach_msg(&message.header, MACH_SEND_MSG, message.header.msgh_size, 0,
                    MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
}

int atr_mach_stream_receive(void *opaque_stream, uint8_t *bytes,
                            size_t capacity, size_t *length) {
    if (opaque_stream == NULL || bytes == NULL || capacity == 0 ||
        length == NULL) {
        return KERN_INVALID_ARGUMENT;
    }
    *length = 0;
    atr_mach_stream_t *stream = opaque_stream;
    atr_received_data_message_t incoming = {0};
    kern_return_t error =
        mach_msg(&incoming.message.header, MACH_RCV_MSG, 0,
                 (mach_msg_size_t)sizeof(incoming), stream->receive_port,
                 MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    if (error != KERN_SUCCESS) {
        return error;
    }
    if (incoming.message.header.msgh_id == ATR_MACH_CLOSE) {
        return KERN_SUCCESS;
    }
    size_t header_size = offsetof(atr_data_message_t, payload);
    if (incoming.message.header.msgh_id != ATR_MACH_DATA ||
        incoming.message.header.msgh_size < header_size ||
        incoming.message.length > ATR_MACH_MAX_PAYLOAD ||
        incoming.message.length > capacity ||
        header_size + incoming.message.length >
            incoming.message.header.msgh_size) {
        return KERN_INVALID_ARGUMENT;
    }
    memcpy(bytes, incoming.message.payload, incoming.message.length);
    *length = incoming.message.length;
    return KERN_SUCCESS;
}

void atr_mach_stream_destroy(void *opaque_stream) {
    if (opaque_stream == NULL) {
        return;
    }
    atr_mach_stream_t *stream = opaque_stream;
    if (MACH_PORT_VALID(stream->send_port)) {
        mach_msg_header_t close = {0};
        close.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
        close.msgh_size = (mach_msg_size_t)sizeof(close);
        close.msgh_remote_port = stream->send_port;
        close.msgh_id = ATR_MACH_CLOSE;
        (void)mach_msg(&close, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                       close.msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
    }
    atr_release_send(stream->send_port);
    atr_destroy_receive(stream->receive_port);
    free(stream);
}
