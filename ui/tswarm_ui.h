/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_ui.h
 * @brief The TensorSwarm UI (spec §14.1), one C + elimgui program built twice: native (SDL3) and WASM (served by
 *        tswarmd). It only calls the control API; no logic lives in it. Screens: downloads (progress, state, actions,
 *        copy magnet links), add by link, the licence shown before a model downloads, seeding, settings, and the
 *        first-use notice.
 *        The platform supplies tswarm_ui_platform_request and feeds replies back through tswarm_ui_on_response.
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_UI_H
#define TSWARM_UI_H

#include <stddef.h>

/** Platform hook: send one API request (path under /api/, body JSON or NULL); answer with tswarm_ui_on_response. */
void tswarm_ui_platform_request(int request_id, const char *method, const char *path, const char *body);

/** have_token: the platform holds the daemon's token (web: from the page link; native: from the state dir). */
void tswarm_ui_init(int have_token);

/** Builds one frame (between eli_frame_begin and eli_frame_end); polls the API about once a second. */
void tswarm_ui_frame(double now_seconds);

/** A reply to tswarm_ui_platform_request (status 0: the daemon did not answer). */
void tswarm_ui_on_response(int request_id, int status, const char *body, size_t length);

/** Gate tests: adds link through the Add path and accepts its licence through the Accept path. */
void tswarm_ui_autotest(const char *link);

/** @return 0 while the autotest download runs, 1 when it is done and its magnet links were copied, -1 when it failed. */
int tswarm_ui_autotest_result(void);

#endif
