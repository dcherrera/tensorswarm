/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file fuzz_upnp.c
 * @brief Fuzz target: what a LAN device sends during UPnP port mapping: HTTP responses (lengths, chunked coding),
 *        SSDP search replies, URLs, IGD descriptions and SOAP replies. Accepted values fit their buffers and hold only
 *        URL-safe printable ASCII; bodies stay under the response cap.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/nat/tsw_upnp.h"
#include "../../src/net/tsw_http_client.h"

#include <stdlib.h>
#include <string.h>

#define CHUNKED "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n<a>b\r\n0\r\n\r\n"
#define SEARCH  "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://10.0.0.1:5000/d.xml\r\n\r\n"
#define DESCRIPTION "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>" \
                    "<controlURL>/ctl/IPConn</controlURL></service><m:errorCode>725</m:errorCode>"
const char *const tsw_fuzz_seeds[] = { CHUNKED, SEARCH, DESCRIPTION, "http://10.0.0.1:80/x" };
const size_t tsw_fuzz_seed_lengths[] = { sizeof CHUNKED - 1, sizeof SEARCH - 1, sizeof DESCRIPTION - 1, 20 };
const size_t tsw_fuzz_seed_count = 4;

static void check_value(const char *value, size_t capacity) {
    size_t length = strnlen(value, capacity);
    if (length == 0 || length >= capacity) abort();
    for (size_t i = 0; i < length; i++)
        if ((unsigned char)value[i] <= 0x20 || (unsigned char)value[i] >= 0x7f || value[i] == '<' || value[i] == '&') abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tsw_byte_buffer body;
    tsw_byte_buffer_init(&body);
    int status;
    for (int closed = 0; closed < 2; closed++)
        if (tsw_http_parse_response(data, size, closed, &status, &body) == 1 &&
            (body.length > TSW_HTTP_MAX_RESPONSE || body.length > size || status < 100 || status > 599)) abort();
    tsw_byte_buffer_free(&body);
    char location[TSW_UPNP_MAX_URL], host[64], path[TSW_UPNP_MAX_URL], service[TSW_UPNP_MAX_SERVICE], control[TSW_UPNP_MAX_URL];
    if (tsw_upnp_parse_search_response(data, size, location, sizeof location) == 0) {
        check_value(location, sizeof location);
        if (strncmp(location, "http://", 7) != 0) abort();
        uint16_t port;
        if (tsw_upnp_parse_url(location, host, sizeof host, &port, path, sizeof path) == 0 && (port == 0 || path[0] != '/')) abort();
    }
    if (tsw_upnp_find_control(data, size, service, sizeof service, control, sizeof control) == 0) {
        check_value(service, sizeof service);
        check_value(control, sizeof control);
    }
    char value[32];
    if (tsw_upnp_element(data, size, "errorCode", value, sizeof value) == 0) check_value(value, sizeof value);
    char text[300];
    size_t length = size < sizeof text - 1 ? size : sizeof text - 1;
    memcpy(text, data, length);
    text[length] = '\0';
    uint16_t port;
    if (tsw_upnp_parse_url(text, host, sizeof host, &port, path, sizeof path) == 0 && (port == 0 || path[0] != '/' || !host[0])) abort();
    return 0;
}
