/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_ui_native.c
 * @brief `tswarm-ui`, the UI's native build (SDL3 + elimgui's SDL3 backend). Finds the running tswarmd by its state
 *        dir and calls the API over loopback with the token (requests are short and local, so they run inline).
 *        Usage: tswarm-ui [--state-dir DIR] [--autotest LINK] [--hidden]
 *        (--autotest adds LINK, accepts its licence, and exits 0 when the download is done and its magnet links
 *        were copied (kept off the real clipboard), 1 when it failed.)
 *
 * @status None
 * @issues None
 * @todo None
 */

#define _POSIX_C_SOURCE 200809L
#define ELI_IMPLEMENTATION
#include <eli/elimgui.h>
#include <sdl3/eli_sdl3_platform.h>
#include <sdl3/eli_sdl3_renderer.h>

#include <SDL3/SDL.h>

#include "tswarm_ui.h"
#include "../src/control/tsw_control_client.h"

#include <stdio.h>
#include <string.h>

#define AUTOTEST_TIMEOUT_MS (3 * 60 * 1000)

static tsw_control_client g_client;
static int g_have_daemon;

void tswarm_ui_platform_request(int request_id, const char *method, const char *path, const char *body) {
    tsw_byte_buffer response;
    tsw_byte_buffer_init(&response);
    int status = g_have_daemon ? tsw_control_client_call(&g_client, method, path, body, &response) : 0;
    tswarm_ui_on_response(request_id, status, (const char *)response.bytes, response.out_of_memory ? 0 : response.length);
    tsw_byte_buffer_free(&response);
}

typedef struct {
    const char *state_dir;
    const char *autotest;
    int         hidden;
} ui_options;

static int parse_options(int argc, char **argv, ui_options *options) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--hidden") == 0) options->hidden = 1;
        else if (i + 1 < argc && strcmp(argv[i], "--state-dir") == 0) options->state_dir = argv[++i];
        else if (i + 1 < argc && strcmp(argv[i], "--autotest") == 0) options->autotest = argv[++i];
        else return -1;
    }
    return 0;
}

static int start_window(const ui_options *options, SDL_Window **window, SDL_Renderer **renderer, eli_font_atlas **atlas) {
    if (!SDL_Init(SDL_INIT_VIDEO)) {
        fprintf(stderr, "tswarm-ui: SDL_Init failed: %s\n", SDL_GetError());
        return -1;
    }
    SDL_WindowFlags flags = SDL_WINDOW_RESIZABLE | SDL_WINDOW_HIGH_PIXEL_DENSITY | (options->hidden ? SDL_WINDOW_HIDDEN : 0);
    if (!SDL_CreateWindowAndRenderer("TensorSwarm", 1100, 720, flags, window, renderer)) {
        fprintf(stderr, "tswarm-ui: cannot open a window: %s\n", SDL_GetError());
        return -1;
    }
    eli_context *context = eli_create_context();
    eli_style_colors_dark(&context->style);
    eli_sdl3_renderer_config config = { .drawable_count = 2, .vsync = ELI_SDL3_VSYNC_ON, .release_when_hidden = true };
    if (!eli_sdl3_platform_init(*window) || !eli_sdl3_renderer_init_ex(*renderer, &config)) return -1;
    *atlas = eli_font_atlas_create();
    eli_font_config font_config = eli_font_config_default();
    font_config.rasterizer_density = SDL_GetWindowPixelDensity(*window);
    eli_font *font = eli_font_atlas_add_font_default(*atlas, &font_config);
    context->io.fonts = *atlas;
    context->io.font_default = font;
    if (!font || !eli_font_atlas_build(*atlas) || !eli_sdl3_renderer_create_fonts_texture(*atlas)) return -1;
    eli_push_font(font);
    eli_font_atlas_release_cpu_pixels(*atlas);
    return 0;
}

/* @return 0 to keep going, 1 quit asked, 2 autotest finished. */
static int run_frame(SDL_Renderer *renderer, const ui_options *options) {
    SDL_Event event;
    int quit = 0;
    if (SDL_WaitEventTimeout(&event, 100)) {
        do {
            if (event.type == SDL_EVENT_QUIT || event.type == SDL_EVENT_WINDOW_CLOSE_REQUESTED) quit = 1;
            eli_sdl3_renderer_process_event(&event);
            eli_sdl3_platform_process_event(&event);
        } while (SDL_PollEvent(&event));
    }
    eli_sdl3_platform_new_frame();
    eli_frame_begin();
    tswarm_ui_frame((double)SDL_GetTicks() / 1000.0);
    eli_frame_end();
    eli_sdl3_platform_end_frame();
    SDL_SetRenderDrawColor(renderer, 20, 20, 24, 255);
    SDL_RenderClear(renderer);
    eli_sdl3_renderer_render_draw_data(eli_get_draw_data());
    SDL_RenderPresent(renderer);
    if (quit) return 1;
    return options->autotest && tswarm_ui_autotest_result() != 0 ? 2 : 0;
}

int main(int argc, char **argv) {
    ui_options options = { 0 };
    if (parse_options(argc, argv, &options) != 0) {
        fprintf(stderr, "usage: tswarm-ui [--state-dir DIR] [--autotest LINK] [--hidden]\n");
        return 2;
    }
    g_have_daemon = tsw_control_client_find(options.state_dir, &g_client) == 0;
    if (!g_have_daemon) fprintf(stderr, "tswarm-ui: no tswarmd for this state dir (start tswarmd)\n");
    SDL_Window *window = NULL;
    SDL_Renderer *renderer = NULL;
    eli_font_atlas *atlas = NULL;
    if (start_window(&options, &window, &renderer, &atlas) != 0) return 1;
    tswarm_ui_init(g_have_daemon);
    if (options.autotest) tswarm_ui_autotest(options.autotest);
    Uint64 started = SDL_GetTicks();
    int state = 0;
    while (state == 0) {
        state = run_frame(renderer, &options);
        if (options.autotest && SDL_GetTicks() - started > AUTOTEST_TIMEOUT_MS) break;
    }
    int result = options.autotest ? (tswarm_ui_autotest_result() == 1 ? 0 : 1) : 0;
    if (options.autotest) printf("tswarm-ui: autotest %s\n", result == 0 ? "done" : "failed");
    eli_sdl3_renderer_shutdown();
    eli_sdl3_platform_shutdown();
    eli_destroy_context(NULL);
    eli_font_atlas_destroy(atlas);
    SDL_DestroyRenderer(renderer);
    SDL_DestroyWindow(window);
    SDL_Quit();
    memset(g_client.token, 0, sizeof g_client.token);
    return result;
}
