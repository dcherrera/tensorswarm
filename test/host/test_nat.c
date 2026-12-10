/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file test_nat.c
 * @brief Tests for port mapping: PCP and NAT-PMP byte layouts (RFC 6887, 6886) and reply checks, the Linux route
 *        table parser, the LAN HTTP response parser (lengths, chunked coding, caps), SSDP replies, URLs, the IGD
 *        description and SOAP element scanners.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "../../src/nat/tsw_gateway.h"
#include "../../src/nat/tsw_natpmp.h"
#include "../../src/nat/tsw_upnp.h"
#include "../../src/net/tsw_http_client.h"
#include "tsw_test_check.h"

#include <string.h>

static const uint8_t client_ip[4] = { 10, 0, 0, 20 };

static void make_pcp_reply(const uint8_t *request, uint8_t *reply) {
    memcpy(reply, request, TSW_PCP_MAP_SIZE);
    reply[1] = 0x81;
    reply[3] = 0;
    reply[42] = 0x1f;   /* external port 0x1f90 = 8080 */
    reply[43] = 0x90;
    memcpy(reply + 56, (const uint8_t[]){ 203, 0, 113, 7 }, 4);
}

static void test_pcp(void) {
    tsw_port_mapping request = { .protocol = TSW_MAP_TCP, .internal_port = 6881, .external_port = 6881, .lifetime = 7200 };
    memset(request.nonce, 0xab, 12);
    uint8_t packet[TSW_PCP_MAP_SIZE], reply[TSW_PCP_MAP_SIZE + 4];
    TSW_CHECK(tsw_pcp_encode_map(&request, client_ip, packet, sizeof packet) == 60);
    TSW_CHECK(packet[0] == 2 && packet[1] == 1 && packet[2] == 0 && packet[3] == 0);
    TSW_CHECK(packet[4] == 0 && packet[5] == 0 && packet[6] == 0x1c && packet[7] == 0x20);            /* lifetime 7200 */
    TSW_CHECK(packet[18] == 0xff && packet[19] == 0xff && memcmp(packet + 20, client_ip, 4) == 0);   /* ::ffff:client */
    TSW_CHECK(packet[24] == 0xab && packet[35] == 0xab && packet[36] == 6);
    TSW_CHECK(packet[40] == 0x1a && packet[41] == 0xe1 && packet[42] == 0x1a && packet[43] == 0xe1);  /* ports 6881 */
    TSW_CHECK(packet[54] == 0xff && packet[55] == 0xff && packet[56] == 0);                           /* any address */
    request.protocol = 99;
    TSW_CHECK(tsw_pcp_encode_map(&request, client_ip, packet, sizeof packet) < 0);
    request.protocol = TSW_MAP_TCP;
    tsw_pcp_encode_map(&request, client_ip, packet, sizeof packet);

    tsw_port_mapping result;
    int code;
    make_pcp_reply(packet, reply);
    TSW_CHECK(tsw_pcp_parse_map(reply, 60, &request, &result, &code) == 0);
    TSW_CHECK(result.external_port == 8080 && result.lifetime == 7200 && result.method == 1 && result.external_ip[0] == 203);
    reply[30] ^= 1;
    TSW_CHECK(tsw_pcp_parse_map(reply, 60, &request, &result, &code) == -1);   /* another request's nonce */
    make_pcp_reply(packet, reply);
    reply[1] = 0x01;
    TSW_CHECK(tsw_pcp_parse_map(reply, 60, &request, &result, &code) == -1);   /* not a response */
    make_pcp_reply(packet, reply);
    reply[41] ^= 1;
    TSW_CHECK(tsw_pcp_parse_map(reply, 60, &request, &result, &code) == -1);   /* another internal port */
    make_pcp_reply(packet, reply);
    TSW_CHECK(tsw_pcp_parse_map(reply, 58, &request, &result, &code) == -1);   /* short */
    TSW_CHECK(tsw_pcp_parse_map(reply, 62, &request, &result, &code) == -1);   /* not a multiple of 4 */
    reply[55] = 0;
    TSW_CHECK(tsw_pcp_parse_map(reply, 60, &request, &result, &code) == -1);   /* an IPv6 answer to an IPv4 ask */
    make_pcp_reply(packet, reply);
    reply[3] = 8;   /* NO_RESOURCES */
    TSW_CHECK(tsw_pcp_parse_map(reply, 60, &request, &result, &code) == 2 && code == 8);
    static const uint8_t natpmp_only[8] = { 0, 0x81, 0, 1, 0, 0, 0, 9 };
    TSW_CHECK(tsw_pcp_parse_map(natpmp_only, 8, &request, &result, &code) == 1);
}

static void test_natpmp(void) {
    tsw_port_mapping request = { .protocol = TSW_MAP_UDP, .internal_port = 6881, .external_port = 7000, .lifetime = 3600 };
    uint8_t packet[12];
    TSW_CHECK(tsw_natpmp_encode_map(&request, packet, sizeof packet) == 12);
    static const uint8_t expected[12] = { 0, 1, 0, 0, 0x1a, 0xe1, 0x1b, 0x58, 0, 0, 0x0e, 0x10 };
    TSW_CHECK(memcmp(packet, expected, 12) == 0);
    request.lifetime = 0;
    tsw_natpmp_encode_map(&request, packet, sizeof packet);
    TSW_CHECK(packet[6] == 0 && packet[7] == 0);   /* a delete names no external port */
    request.lifetime = 3600;
    uint8_t reply[16] = { 0, 129, 0, 0, 0, 0, 1, 0, 0x1a, 0xe1, 0x1b, 0x59, 0, 0, 0x0e, 0x10 };
    tsw_port_mapping result;
    int code;
    TSW_CHECK(tsw_natpmp_parse_map(reply, 16, &request, &result, &code) == 0 && result.external_port == 7001 && result.method == 2);
    TSW_CHECK(tsw_natpmp_parse_map(reply, 15, &request, &result, &code) == -1);
    reply[1] = 130;
    TSW_CHECK(tsw_natpmp_parse_map(reply, 16, &request, &result, &code) == -1);   /* a TCP reply to a UDP request */
    reply[1] = 129;
    reply[9] = 0xe2;
    TSW_CHECK(tsw_natpmp_parse_map(reply, 16, &request, &result, &code) == -1);   /* another internal port */
    reply[9] = 0xe1;
    reply[3] = 3;
    TSW_CHECK(tsw_natpmp_parse_map(reply, 16, &request, &result, &code) == 2 && code == 3);
    uint8_t address[12] = { 0, 128, 0, 0, 0, 0, 0, 5, 198, 51, 100, 1 }, ip[4];
    TSW_CHECK(tsw_natpmp_parse_address(address, 12, ip, &code) == 0 && ip[0] == 198 && ip[3] == 1);
    TSW_CHECK(tsw_natpmp_parse_address(address, 11, ip, &code) == -1);
}

static void test_proc_route(void) {
    char gateway[32];
    const char *table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                        "eth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
                        "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
    TSW_CHECK(tsw_gateway_parse_proc_route(table, gateway, sizeof gateway) == 0 && strcmp(gateway, "10.0.0.1") == 0);
    TSW_CHECK(tsw_gateway_parse_proc_route("Iface\tDestination\tGateway\n"
                                           "eth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n", gateway, sizeof gateway) != 0);
    TSW_CHECK(tsw_gateway_parse_proc_route("", gateway, sizeof gateway) != 0);
}

static int parse_text(const char *text, int closed, int *status, tsw_byte_buffer *body) {
    return tsw_http_parse_response((const uint8_t *)text, strlen(text), closed, status, body);
}

static void test_http_parser(void) {
    tsw_byte_buffer body;
    tsw_byte_buffer_init(&body);
    int status = 0;
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 0, &status, &body) == 1 && status == 200 &&
              body.length == 5 && memcmp(body.bytes, "hello", 5) == 0);
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", 0, &status, &body) == 0);    /* more to come */
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", 1, &status, &body) == -1);   /* closed short */
    TSW_CHECK(parse_text("HTTP/1.1 500 Internal\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n", 0,
                         &status, &body) == 1 && status == 500 && body.length == 5 && memcmp(body.bytes, "abcde", 5) == 0);
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab", 0, &status, &body) == 0);
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcX\r\n0\r\n\r\n", 0, &status, &body) == -1);
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", 0, &status, &body) == -1);
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffff\r\n", 0, &status, &body) == -1);   /* over cap */
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", 0, &status, &body) == -1);
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n", 0, &status, &body) == -1);
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", 0, &status, &body) == -1);
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\n\r\nto the end", 0, &status, &body) == 0);
    TSW_CHECK(parse_text("HTTP/1.1 200 OK\r\n\r\nto the end", 1, &status, &body) == 1 && body.length == 10);
    TSW_CHECK(parse_text("HTTP/2 200\r\n\r\n", 1, &status, &body) == -1);
    TSW_CHECK(parse_text("HTTP/1.1 2000 OK\r\n\r\n", 1, &status, &body) == -1);
    TSW_CHECK(parse_text("HTTP/1.1 099 OK\r\n\r\n", 1, &status, &body) == -1);
    char headers[TSW_HTTP_MAX_HEADERS + 64];
    memset(headers, 'a', sizeof headers);
    memcpy(headers, "HTTP/1.1 200 OK\r\nX: ", 20);
    TSW_CHECK(tsw_http_parse_response((const uint8_t *)headers, sizeof headers, 0, &status, &body) == -1);   /* headers too long */
    tsw_byte_buffer_free(&body);
}

static void test_upnp_text(void) {
    char location[TSW_UPNP_MAX_URL], host[64], path[128];
    const char *reply = "HTTP/1.1 200 OK\r\nST: x\r\nlocation:  http://10.0.0.1:5000/rootDesc.xml \r\n\r\n";
    TSW_CHECK(tsw_upnp_parse_search_response((const uint8_t *)reply, strlen(reply), location, sizeof location) == 0 &&
              strcmp(location, "http://10.0.0.1:5000/rootDesc.xml") == 0);
    const char *not_ok = "HTTP/1.1 404 Not Found\r\nLOCATION: http://10.0.0.1/\r\n\r\n";
    TSW_CHECK(tsw_upnp_parse_search_response((const uint8_t *)not_ok, strlen(not_ok), location, sizeof location) != 0);
    const char *https = "HTTP/1.1 200 OK\r\nLOCATION: https://10.0.0.1/\r\n\r\n";
    TSW_CHECK(tsw_upnp_parse_search_response((const uint8_t *)https, strlen(https), location, sizeof location) != 0);
    const char *after = "HTTP/1.1 200 OK\r\nST: x\r\n\r\nLOCATION: http://10.0.0.1/\r\n";
    TSW_CHECK(tsw_upnp_parse_search_response((const uint8_t *)after, strlen(after), location, sizeof location) != 0);

    uint16_t port;
    TSW_CHECK(tsw_upnp_parse_url("http://10.0.0.1:49152/ctl", host, sizeof host, &port, path, sizeof path) == 0 &&
              strcmp(host, "10.0.0.1") == 0 && port == 49152 && strcmp(path, "/ctl") == 0);
    TSW_CHECK(tsw_upnp_parse_url("http://10.0.0.1", host, sizeof host, &port, path, sizeof path) == 0 && port == 80 && strcmp(path, "/") == 0);
    TSW_CHECK(tsw_upnp_parse_url("http://router.lan/x", host, sizeof host, &port, path, sizeof path) != 0);   /* names refused */
    TSW_CHECK(tsw_upnp_parse_url("http://10.0.0.1:0/x", host, sizeof host, &port, path, sizeof path) != 0);
    TSW_CHECK(tsw_upnp_parse_url("http://10.0.0.1:70000/x", host, sizeof host, &port, path, sizeof path) != 0);
    TSW_CHECK(tsw_upnp_parse_url("http://10.0.0.1:80x/x", host, sizeof host, &port, path, sizeof path) != 0);
    TSW_CHECK(tsw_upnp_parse_url("ftp://10.0.0.1/x", host, sizeof host, &port, path, sizeof path) != 0);

    const char *description =
        "<root><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>"
        "<controlURL>/l3f</controlURL></service><service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
        "</serviceType><controlURL>/common</controlURL></service><service><serviceType>"
        "urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><serviceId>x</serviceId>"
        "<controlURL>\n /ctl/PPP \n</controlURL></service></root>";
    char service[TSW_UPNP_MAX_SERVICE], control[TSW_UPNP_MAX_URL];
    TSW_CHECK(tsw_upnp_find_control((const uint8_t *)description, strlen(description), service, sizeof service, control,
                                    sizeof control) == 0 &&
              strcmp(service, "urn:schemas-upnp-org:service:WANPPPConnection:1") == 0 && strcmp(control, "/ctl/PPP") == 0);
    const char *no_control = "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType></service>"
                             "<service><serviceType>urn:schemas-upnp-org:service:Other:1</serviceType><controlURL>/other</controlURL>";
    TSW_CHECK(tsw_upnp_find_control((const uint8_t *)no_control, strlen(no_control), service, sizeof service, control,
                                    sizeof control) != 0);   /* another service's control URL is not taken */
    const char *bad_value = "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/a&b</controlURL>";
    TSW_CHECK(tsw_upnp_find_control((const uint8_t *)bad_value, strlen(bad_value), service, sizeof service, control,
                                    sizeof control) != 0);

    char value[32];
    const char *soap = "<s:Body><m:GetExternalIPAddressResponse><m:NewExternalIPAddress>198.51.100.4</m:NewExternalIPAddress>";
    TSW_CHECK(tsw_upnp_element((const uint8_t *)soap, strlen(soap), "NewExternalIPAddress", value, sizeof value) == 0 &&
              strcmp(value, "198.51.100.4") == 0);
    const char *fault = "<detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>725</errorCode>";
    TSW_CHECK(tsw_upnp_element((const uint8_t *)fault, strlen(fault), "errorCode", value, sizeof value) == 0 && strcmp(value, "725") == 0);
    TSW_CHECK(tsw_upnp_element((const uint8_t *)"<errorCode/>", 12, "errorCode", value, sizeof value) != 0);
    TSW_CHECK(tsw_upnp_element((const uint8_t *)"<errorCode>", 11, "errorCode", value, sizeof value) != 0);
}

int main(void) {
    test_pcp();
    test_natpmp();
    test_proc_route();
    test_http_parser();
    test_upnp_text();
    return TSW_TEST_REPORT("test_nat");
}
