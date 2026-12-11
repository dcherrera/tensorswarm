/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarmd_api.h
 * @brief The control API routes (spec §14.1), for requests that passed tsw_control_check_api:
 *          GET  /api/status                         daemon, seeder and first-use state
 *          GET  /api/downloads                      every download
 *          GET  /api/downloads/<id>/magnets         a finished download's v2 magnet links (one per file)
 *          POST /api/downloads            {"link"}  add by link (tswarm:f/, tswarm:m/, tswarm:k/, magnet)
 *          POST /api/downloads/<id>/<action>  {}    accept (licence shown) | pause | resume | remove
 *          GET  /api/settings, POST /api/settings   read / change (only the fields given)
 *        Replies are JSON; errors are {"error": "<reason>"}.
 *
 * @status None
 * @issues Peers and per-source rates are not reported (they live in the download children).
 * @todo None
 */

#ifndef TSWARMD_API_H
#define TSWARMD_API_H

#include "tswarmd.h"
#include "../buffer/tsw_byte_buffer.h"
#include "../control/tsw_control_request.h"

#define TSWARMD_API_VERSION "0.7"

/** Routes one API request. @return the HTTP status; body holds the JSON reply. */
int tswarmd_api_handle(tswarmd *daemon, const tsw_control_request *request, tsw_byte_buffer *body);

#endif
