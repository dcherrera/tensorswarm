/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_upnp.h
 * @brief Port mapping through a UPnP Internet Gateway Device: SSDP search (M-SEARCH to 239.255.255.250:1900), the
 *        device description (finds the WANIPConnection:1/2 or WANPPPConnection:1 control URL), and SOAP
 *        AddPortMapping / DeletePortMapping / GetExternalIPAddress. Untrusted input is handled strictly: the
 *        description and control URLs must be plain http on the host that answered the search, responses are capped
 *        (tsw_http_client), element values are length-checked and character-checked.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSW_UPNP_H
#define TSW_UPNP_H

#include <stddef.h>
#include <stdint.h>

#define TSW_UPNP_SSDP_GROUP   "239.255.255.250:1900"
#define TSW_UPNP_MAX_URL      256
#define TSW_UPNP_MAX_SERVICE  64

typedef struct {
    char     host[64];                       /* IPv4 of the device (it answered the search) */
    uint16_t port;
    char     control_path[TSW_UPNP_MAX_URL];
    char     service_type[TSW_UPNP_MAX_SERVICE];
    char     local_address[64];              /* ours, towards the device: NewInternalClient */
} tsw_upnp_gateway;

/** From an SSDP search response: the LOCATION header. @return 0, or -1 (not a 200 response, no or bad LOCATION). */
int tsw_upnp_parse_search_response(const uint8_t *bytes, size_t length, char *location, size_t capacity);

/** Splits an absolute `http://IPv4[:port]/path` URL. @return 0, or -1. */
int tsw_upnp_parse_url(const char *url, char *host, size_t host_capacity, uint16_t *port, char *path, size_t path_capacity);

/**
 * From a device description: the first WAN connection service and its control URL (absolute or a path).
 * @return 0, or -1 when there is none or a value is malformed.
 */
int tsw_upnp_find_control(const uint8_t *xml, size_t length, char *service_type, size_t service_capacity, char *control_url,
                          size_t control_capacity);

/** The text of the first <name> (or <prefix:name>) element: printable ASCII, no '<' or '&'. @return 0, or -1. */
int tsw_upnp_element(const uint8_t *xml, size_t length, const char *name, char *value, size_t capacity);

/**
 * Searches for a gateway (target "host:port" for tests; NULL: the SSDP group) for up to timeout_ms, fetches its
 * description and fills gateway. @return 0, or -1 when none was usable.
 */
int tsw_upnp_discover(const char *target, int timeout_ms, tsw_upnp_gateway *gateway);

/** AddPortMapping (TCP or UDP as "TCP" / "UDP"); a gateway that takes only permanent leases gets lease 0.
 *  @return 0, or -1 with the UPnP error code in *error_code when the device gave one. */
int tsw_upnp_add_mapping(const tsw_upnp_gateway *gateway, const char *protocol, uint16_t external_port, uint16_t internal_port,
                         uint32_t lease_seconds, int *error_code);

/** DeletePortMapping. @return 0, or -1. */
int tsw_upnp_delete_mapping(const tsw_upnp_gateway *gateway, const char *protocol, uint16_t external_port);

/** GetExternalIPAddress as dotted text. @return 0, or -1. */
int tsw_upnp_external_address(const tsw_upnp_gateway *gateway, char *text, size_t capacity);

#endif
