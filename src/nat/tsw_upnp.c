/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_upnp.c
 * @brief Implementation of UPnP IGD discovery and port mapping.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_upnp.h"
#include "tsw_gateway.h"
#include "../net/tsw_clock.h"
#include "../net/tsw_http_client.h"
#include "../net/tsw_tcp_socket.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define HTTP_TIMEOUT_MS      5000
#define MAX_SEARCH_REPLIES   16
#define ERROR_PERMANENT_ONLY 725   /* OnlyPermanentLeasesSupported */

static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

static int starts_with_nocase(const uint8_t *at, size_t length, const char *prefix) {
    size_t prefix_length = strlen(prefix);
    if (length < prefix_length) return 0;
    for (size_t i = 0; i < prefix_length; i++) if (lower(at[i]) != lower((unsigned char)prefix[i])) return 0;
    return 1;
}

/* Copies a trimmed value of URL-safe printable ASCII. @return 0, or -1. */
static int copy_value(const uint8_t *at, size_t length, char *out, size_t capacity) {
    while (length > 0 && (*at == ' ' || *at == '\t' || *at == '\r' || *at == '\n')) at++, length--;
    while (length > 0 && (at[length - 1] == ' ' || at[length - 1] == '\t' || at[length - 1] == '\r' || at[length - 1] == '\n')) length--;
    if (length == 0 || length >= capacity) return -1;
    for (size_t i = 0; i < length; i++)
        if (at[i] <= 0x20 || at[i] >= 0x7f || at[i] == '<' || at[i] == '&' || at[i] == '"') return -1;
    memcpy(out, at, length);
    out[length] = '\0';
    return 0;
}

int tsw_upnp_parse_search_response(const uint8_t *bytes, size_t length, char *location, size_t capacity) {
    if (length < 12 || memcmp(bytes, "HTTP/1.1 200", 12) != 0) return -1;
    for (size_t at = 0; at < length; ) {
        size_t end = at;
        while (end < length && bytes[end] != '\n') end++;
        size_t line_length = end - at;
        if (line_length <= 1 && at > 0) return -1;   /* blank line: end of headers, no LOCATION */
        if (starts_with_nocase(bytes + at, line_length, "location:"))
            return copy_value(bytes + at + 9, line_length - 9, location, capacity) == 0 && strncmp(location, "http://", 7) == 0 ? 0 : -1;
        at = end + 1;
    }
    return -1;
}

int tsw_upnp_parse_url(const char *url, char *host, size_t host_capacity, uint16_t *port, char *path, size_t path_capacity) {
    if (strncmp(url, "http://", 7) != 0) return -1;
    const char *authority = url + 7, *slash = strchr(authority, '/');
    size_t authority_length = slash ? (size_t)(slash - authority) : strlen(authority);
    const char *colon = memchr(authority, ':', authority_length);
    size_t host_length = colon ? (size_t)(colon - authority) : authority_length;
    if (host_length == 0 || host_length >= host_capacity) return -1;
    memcpy(host, authority, host_length);
    host[host_length] = '\0';
    struct in_addr check;
    if (inet_pton(AF_INET, host, &check) != 1) return -1;   /* routers give IPv4 literals; names are refused */
    long number = 80;
    if (colon) {
        char *end;
        number = strtol(colon + 1, &end, 10);
        if (end != authority + authority_length || number < 1 || number > 65535) return -1;
    }
    *port = (uint16_t)number;
    return snprintf(path, path_capacity, "%s", slash ? slash : "/") < (int)path_capacity ? 0 : -1;
}

/* Finds <name> or <prefix:name> (attributes allowed) from offset; the value runs to the next '<'.
 * @return 0 with value_start / value_length and *next after the value, or -1. */
static int find_element(const uint8_t *xml, size_t length, size_t offset, const char *name, size_t *value_start,
                        size_t *value_length, size_t *next) {
    size_t name_length = strlen(name);
    for (size_t at = offset; at < length; at++) {
        if (xml[at] != '<' || at + 1 >= length || xml[at + 1] == '/') continue;
        size_t tag = at + 1, close = tag;
        while (close < length && xml[close] != '>' && close - tag < 128) close++;
        if (close >= length || xml[close] != '>') continue;
        size_t name_start = tag;
        for (size_t i = tag; i < close && xml[i] != ' '; i++) if (xml[i] == ':') name_start = i + 1;
        size_t name_end = name_start;
        while (name_end < close && xml[name_end] != ' ' && xml[name_end] != '/') name_end++;
        if (name_end - name_start != name_length || memcmp(xml + name_start, name, name_length) != 0 || xml[close - 1] == '/') continue;
        size_t end = close + 1;
        while (end < length && xml[end] != '<') end++;
        *value_start = close + 1;
        *value_length = end - (close + 1);
        *next = end;
        return 0;
    }
    return -1;
}

int tsw_upnp_element(const uint8_t *xml, size_t length, const char *name, char *value, size_t capacity) {
    size_t start, value_length, next;
    if (find_element(xml, length, 0, name, &start, &value_length, &next) != 0) return -1;
    return copy_value(xml + start, value_length, value, capacity);
}

static int is_wan_service(const char *type) {
    static const char *const services[] = { "urn:schemas-upnp-org:service:WANIPConnection:1",
                                            "urn:schemas-upnp-org:service:WANIPConnection:2",
                                            "urn:schemas-upnp-org:service:WANPPPConnection:1" };
    for (size_t i = 0; i < sizeof services / sizeof services[0]; i++) if (strcmp(type, services[i]) == 0) return 1;
    return 0;
}

int tsw_upnp_find_control(const uint8_t *xml, size_t length, char *service_type, size_t service_capacity, char *control_url,
                          size_t control_capacity) {
    size_t start, value_length, next, offset = 0;
    while (find_element(xml, length, offset, "serviceType", &start, &value_length, &next) == 0) {
        offset = next;
        if (copy_value(xml + start, value_length, service_type, service_capacity) != 0 || !is_wan_service(service_type)) continue;
        size_t following_start, following_length, following_next, control_next;
        size_t limit = find_element(xml, length, next, "serviceType", &following_start, &following_length, &following_next) == 0
                       ? following_start : length;   /* the control URL belongs to this service */
        if (find_element(xml, limit, next, "controlURL", &start, &value_length, &control_next) == 0)
            return copy_value(xml + start, value_length, control_url, control_capacity);
    }
    return -1;
}

/* Resolves the control URL against the device's host. @return 0, or -1 (another host, malformed). */
static int resolve_control(const char *control, tsw_upnp_gateway *gateway) {
    if (strncmp(control, "http://", 7) == 0) {
        char host[64];
        uint16_t port;
        if (tsw_upnp_parse_url(control, host, sizeof host, &port, gateway->control_path, sizeof gateway->control_path) != 0 ||
            strcmp(host, gateway->host) != 0) return -1;
        gateway->port = port;
        return 0;
    }
    return snprintf(gateway->control_path, sizeof gateway->control_path, "%s%s", control[0] == '/' ? "" : "/", control) <
           (int)sizeof gateway->control_path ? 0 : -1;
}

/* One search reply from `responder`: its description must sit on the responder itself. @return 0 when usable. */
static int try_device(const char *location, const char *responder, tsw_upnp_gateway *gateway) {
    char path[TSW_UPNP_MAX_URL], control[TSW_UPNP_MAX_URL];
    memset(gateway, 0, sizeof *gateway);
    if (tsw_upnp_parse_url(location, gateway->host, sizeof gateway->host, &gateway->port, path, sizeof path) != 0 ||
        strcmp(gateway->host, responder) != 0) return -1;
    tsw_byte_buffer description;
    tsw_byte_buffer_init(&description);
    int status = 0;
    int result = tsw_http_request(gateway->host, gateway->port, "GET", path, NULL, NULL, HTTP_TIMEOUT_MS, &status, &description) == 0 &&
                 status == 200 &&
                 tsw_upnp_find_control(description.bytes, description.length, gateway->service_type, sizeof gateway->service_type,
                                       control, sizeof control) == 0 &&
                 resolve_control(control, gateway) == 0 &&
                 tsw_local_address_towards(gateway->host, gateway->local_address, sizeof gateway->local_address) == 0 ? 0 : -1;
    tsw_byte_buffer_free(&description);
    return result;
}

static int send_searches(int fd, const struct sockaddr_in *to) {
    static const char *const targets[] = { "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                                           "urn:schemas-upnp-org:device:InternetGatewayDevice:2" };
    int sent = 0;
    for (size_t i = 0; i < sizeof targets / sizeof targets[0]; i++) {
        char search[256];
        int length = snprintf(search, sizeof search, "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                              "MAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n", targets[i]);
        sent += sendto(fd, search, (size_t)length, 0, (const struct sockaddr *)to, sizeof *to) == length;
    }
    return sent > 0 ? 0 : -1;
}

int tsw_upnp_discover(const char *target, int timeout_ms, tsw_upnp_gateway *gateway) {
    char host[64];
    uint16_t port;
    struct sockaddr_in to = { .sin_family = AF_INET };
    if (tsw_tcp_parse_endpoint(target ? target : TSW_UPNP_SSDP_GROUP, host, sizeof host, &port) != 0 ||
        inet_pton(AF_INET, host, &to.sin_addr) != 1) return -1;
    to.sin_port = htons(port);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int found = send_searches(fd, &to) == 0 ? 1 : -1;
    int64_t deadline = tsw_clock_ms() + timeout_ms;
    for (int replies = 0; found == 1 && replies < MAX_SEARCH_REPLIES; replies++) {
        int64_t left = deadline - tsw_clock_ms();
        struct pollfd watch = { fd, POLLIN, 0 };
        if (left <= 0 || poll(&watch, 1, (int)left) <= 0) break;
        uint8_t reply[1501];
        struct sockaddr_in from;
        socklen_t from_length = sizeof from;
        ssize_t got = recvfrom(fd, reply, sizeof reply - 1, 0, (struct sockaddr *)&from, &from_length);
        char location[TSW_UPNP_MAX_URL], responder[64];
        if (got <= 0 || from.sin_family != AF_INET || !inet_ntop(AF_INET, &from.sin_addr, responder, sizeof responder) ||
            tsw_upnp_parse_search_response(reply, (size_t)got, location, sizeof location) != 0) continue;
        if (try_device(location, responder, gateway) == 0) found = 0;
    }
    close(fd);
    return found == 0 ? 0 : -1;
}

/* POSTs one SOAP action. @return the HTTP status (0 when no response), response body in reply. */
static int soap_call(const tsw_upnp_gateway *gateway, const char *action, const char *arguments, tsw_byte_buffer *reply) {
    char headers[256], body[1536];
    snprintf(headers, sizeof headers, "Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"%s#%s\"\r\n",
             gateway->service_type, action);
    int length = snprintf(body, sizeof body, "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
                          "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:%s xmlns:u=\"%s\">%s</u:%s>"
                          "</s:Body></s:Envelope>\r\n", action, gateway->service_type, arguments, action);
    int status = 0;
    if (length < 0 || (size_t)length >= sizeof body ||
        tsw_http_request(gateway->host, gateway->port, "POST", gateway->control_path, headers, body, HTTP_TIMEOUT_MS, &status, reply) != 0)
        return 0;
    return status;
}

static int fault_code(const tsw_byte_buffer *reply) {
    char code[16];
    return tsw_upnp_element(reply->bytes, reply->length, "errorCode", code, sizeof code) == 0 ? atoi(code) : 0;
}

int tsw_upnp_add_mapping(const tsw_upnp_gateway *gateway, const char *protocol, uint16_t external_port, uint16_t internal_port,
                         uint32_t lease_seconds, int *error_code) {
    *error_code = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        char arguments[640];
        snprintf(arguments, sizeof arguments, "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
                 "<NewProtocol>%s</NewProtocol><NewInternalPort>%u</NewInternalPort><NewInternalClient>%s</NewInternalClient>"
                 "<NewEnabled>1</NewEnabled><NewPortMappingDescription>TensorSwarm</NewPortMappingDescription>"
                 "<NewLeaseDuration>%u</NewLeaseDuration>", external_port, protocol, internal_port, gateway->local_address,
                 attempt == 0 ? lease_seconds : 0);
        tsw_byte_buffer reply;
        tsw_byte_buffer_init(&reply);
        int status = soap_call(gateway, "AddPortMapping", arguments, &reply);
        *error_code = status == 200 ? 0 : fault_code(&reply);
        tsw_byte_buffer_free(&reply);
        if (status == 200) return 0;
        if (*error_code != ERROR_PERMANENT_ONLY || lease_seconds == 0) return -1;
    }
    return -1;
}

int tsw_upnp_delete_mapping(const tsw_upnp_gateway *gateway, const char *protocol, uint16_t external_port) {
    char arguments[256];
    snprintf(arguments, sizeof arguments, "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
             "<NewProtocol>%s</NewProtocol>", external_port, protocol);
    tsw_byte_buffer reply;
    tsw_byte_buffer_init(&reply);
    int status = soap_call(gateway, "DeletePortMapping", arguments, &reply);
    tsw_byte_buffer_free(&reply);
    return status == 200 ? 0 : -1;
}

int tsw_upnp_external_address(const tsw_upnp_gateway *gateway, char *text, size_t capacity) {
    tsw_byte_buffer reply;
    tsw_byte_buffer_init(&reply);
    struct in_addr check;
    int result = soap_call(gateway, "GetExternalIPAddress", "", &reply) == 200 &&
                 tsw_upnp_element(reply.bytes, reply.length, "NewExternalIPAddress", text, capacity) == 0 &&
                 inet_pton(AF_INET, text, &check) == 1 ? 0 : -1;
    tsw_byte_buffer_free(&reply);
    return result;
}
