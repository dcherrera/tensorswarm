/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_ui_web.c
 * @brief The UI's WASM build (clang --target=wasm32, elimgui's freestanding runtime): the entry points elimgui's
 *        Canvas2D renderer walks (font atlas, draw data, input), and the API bridge. Requests leave through the
 *        JS import tsw_ui_http (fetch with the token, in tswarm_ui.js); replies come back through
 *        tsw_ui_reply_buffer + tsw_ui_reply.
 *
 * @status None
 * @issues None
 * @todo None
 */

#define NDEBUG               /* no stdio in the freestanding build (asserts off before elimgui) */

#include <eli/elimgui.h>
#include "eli_wasm_runtime.h"   /* allocator, snprintf, qsort for wasm32 (from elimgui's web demo) */

#include "tswarm_ui.h"
/* One translation unit: elimgui's web build defines exported functions in its headers. */
#include "tswarm_ui.c"

#define UI_MAX_REPLY (256 * 1024)

JS_IMPORT(tsw_ui_http) void tsw_ui_http(int request_id, const char *method, const char *path, const char *body);

static eli_context *g_context;
static eli_font_atlas *g_atlas;
static unsigned char *g_atlas_pixels;
static int g_atlas_width, g_atlas_height;
static double g_now;
static char g_reply[UI_MAX_REPLY + 1];
static char g_autotest[4096];

void tswarm_ui_platform_request(int request_id, const char *method, const char *path, const char *body) {
    tsw_ui_http(request_id, method, path, body ? body : "");
}

/** Start: have_token = the page link carried #token=. */
JS_EXPORT(tsw_ui_start)
void tsw_ui_start(int have_token) {
    g_context = eli_create_context();
    eli_style_colors_dark(&g_context->style);
    g_atlas = eli_font_atlas_create();
    eli_font_atlas_add_font_default(g_atlas, NULL);
    eli_font_atlas_build(g_atlas);
    eli_font_atlas_set_tex_id(g_atlas, 1);
    int bytes_per_pixel;
    eli_font_atlas_get_tex_data_as_rgba32(g_atlas, &g_atlas_pixels, &g_atlas_width, &g_atlas_height, &bytes_per_pixel);
    eli_push_font(g_atlas->fonts[0]);
    g_context->io.fonts = g_atlas;
    g_context->io.font_default = g_atlas->fonts[0];
    g_context->io.display_size = eli_make_vec2(1280.0f, 720.0f);
    tswarm_ui_init(have_token);
}

/** A buffer of `length` bytes for a reply (NULL when too large); then tsw_ui_reply. */
JS_EXPORT(tsw_ui_reply_buffer)
uintptr_t tsw_ui_reply_buffer(int length) {
    return length >= 0 && length <= UI_MAX_REPLY ? (uintptr_t)g_reply : 0;
}

JS_EXPORT(tsw_ui_reply)
void tsw_ui_reply(int request_id, int status, int length) {
    if (length < 0 || length > UI_MAX_REPLY) length = 0;
    g_reply[length] = '\0';
    tswarm_ui_on_response(request_id, status, g_reply, (size_t)length);
}

/** Gate tests: the link to add and accept (written into the buffer from tsw_ui_autotest_buffer). */
JS_EXPORT(tsw_ui_autotest_buffer)
uintptr_t tsw_ui_autotest_buffer(void) { return (uintptr_t)g_autotest; }

JS_EXPORT(tsw_ui_autotest_start)
void tsw_ui_autotest_start(int length) {
    if (length < 0 || length >= (int)sizeof g_autotest) return;
    g_autotest[length] = '\0';
    tswarm_ui_autotest(g_autotest);
}

JS_EXPORT(tsw_ui_autotest_result)
int tsw_ui_autotest_result(void) { return tswarm_ui_autotest_result(); }

JS_EXPORT(frame)
void frame(double dt) {
    eli_io *io = eli_get_io();
    io->delta_time = (dt > 0.0 && dt < 1.0) ? (float)dt : (1.0f / 60.0f);
    g_now += io->delta_time;
    eli_frame_begin();
    tswarm_ui_frame(g_now);
    eli_frame_end();
}

/* ---- what elimgui's web renderer reads (same layout as elimgui's web demo) ---- */

JS_EXPORT(eli_set_display_size)
void eli_set_display_size(float width, float height) { eli_get_io()->display_size = eli_make_vec2(width, height); }

JS_EXPORT(eli_atlas_pixels)
uintptr_t eli_atlas_pixels(void) { return (uintptr_t)g_atlas_pixels; }

JS_EXPORT(eli_atlas_width)
int eli_atlas_width(void) { return g_atlas_width; }

JS_EXPORT(eli_atlas_height)
int eli_atlas_height(void) { return g_atlas_height; }

static eli_draw_list *draw_list(int index) {
    eli_draw_data *data = eli_get_draw_data();
    return data && index >= 0 && index < data->cmd_lists_count ? data->cmd_lists[index] : NULL;
}

JS_EXPORT(eli_dd_idx_size)
int eli_dd_idx_size(void) { return (int)sizeof(eli_draw_idx); }

JS_EXPORT(eli_dd_list_count)
int eli_dd_list_count(void) {
    eli_draw_data *data = eli_get_draw_data();
    return data ? data->cmd_lists_count : 0;
}

JS_EXPORT(eli_dd_vtx_ptr)
uintptr_t eli_dd_vtx_ptr(int index) { eli_draw_list *list = draw_list(index); return list ? (uintptr_t)list->vtx : 0; }

JS_EXPORT(eli_dd_vtx_count)
int eli_dd_vtx_count(int index) { eli_draw_list *list = draw_list(index); return list ? (int)list->vtx_count : 0; }

JS_EXPORT(eli_dd_idx_ptr)
uintptr_t eli_dd_idx_ptr(int index) { eli_draw_list *list = draw_list(index); return list ? (uintptr_t)list->idx : 0; }

JS_EXPORT(eli_dd_idx_count)
int eli_dd_idx_count(int index) { eli_draw_list *list = draw_list(index); return list ? (int)list->idx_count : 0; }

JS_EXPORT(eli_dd_cmd_ptr)
uintptr_t eli_dd_cmd_ptr(int index) { eli_draw_list *list = draw_list(index); return list ? (uintptr_t)list->cmds : 0; }

JS_EXPORT(eli_dd_cmd_count)
int eli_dd_cmd_count(int index) { eli_draw_list *list = draw_list(index); return list ? (int)list->cmd_count : 0; }

JS_EXPORT(eli_on_mouse_pos)
void eli_on_mouse_pos(float x, float y) { eli_io_add_mouse_pos_event(x, y); }

JS_EXPORT(eli_on_mouse_button)
void eli_on_mouse_button(int button, int down) { eli_io_add_mouse_button_event(button, down != 0); }

JS_EXPORT(eli_on_mouse_wheel)
void eli_on_mouse_wheel(float wheel_x, float wheel_y) { eli_io_add_mouse_wheel_event(wheel_x, wheel_y); }

JS_EXPORT(eli_on_key)
void eli_on_key(int key, int down) { eli_io_add_key_event(key, down != 0); }

JS_EXPORT(eli_set_mac_os_behaviors)
void eli_set_mac_os_behaviors(int enabled) { eli_get_io()->config_mac_os_behaviors = enabled != 0; }

JS_EXPORT(eli_on_char)
void eli_on_char(int codepoint) { eli_io_add_input_character((unsigned int)codepoint); }
