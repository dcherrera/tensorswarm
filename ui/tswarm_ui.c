/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_ui.c
 * @brief Implementation of the TensorSwarm UI screens.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tswarm_ui.h"
#include "../src/json/tsw_json.h"
#include "../src/json/tsw_json_writer.h"

#include <eli/elimgui.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define UI_MAX_DOWNLOADS 64
#define UI_MAX_NODES     2048
#define UI_POLL_SECONDS  1.0

enum { REQUEST_STATUS = 1, REQUEST_DOWNLOADS, REQUEST_SETTINGS, REQUEST_ADD, REQUEST_ACTION, REQUEST_SAVE, REQUEST_MAGNETS };

#define UI_MAX_CLIPBOARD (64 * 1024)

typedef struct {
    unsigned id;
    char     state[24];
    char     name[128];
    char     licence[256];
    char     error[256];
    char     output[512];
    unsigned files;
    double   total, done, rate;
} ui_download;

typedef struct {
    bool seeding, dht, lsd, map_port, public_bootstrap;
    int  upload_kib, download_kib, monthly_gib, listen_port, max_active;
    int  mode;                       /* 0 seed, 1 leech, 2 web (spec §12) */
} ui_settings;

static const char *const mode_names[] = { "seed", "leech", "web" };

static struct {
    int         have_token;
    int         connected;           /* last status request answered */
    double      next_poll;
    int         waiting[REQUEST_MAGNETS + 1];
    ui_download downloads[UI_MAX_DOWNLOADS];
    int         download_count;
    int         seeding_running, seeding_files, seeding_port;
    char        seeding_error[256];
    char        downloads_dir[512];
    int         status_loaded, notice_acknowledged;
    ui_settings settings;
    int         settings_loaded;
    char        link[4096];
    char        message[256];
    char        autotest_link[4096];
    unsigned    autotest_id;
    int         autotest_result;
    int         autotest_copied;     /* magnet links the autotest copied (kept off the real clipboard) */
    char        clipboard[UI_MAX_CLIPBOARD];
} ui;

static tsw_json_node ui_nodes[UI_MAX_NODES];

static void request(int id, const char *method, const char *path, const char *body) {
    ui.waiting[id] = 1;
    tswarm_ui_platform_request(id, method, path, body);
}

void tswarm_ui_init(int have_token) {
    memset(&ui, 0, sizeof ui);
    ui.have_token = have_token;
}

void tswarm_ui_autotest(const char *link) {
    snprintf(ui.autotest_link, sizeof ui.autotest_link, "%s", link);
}

int tswarm_ui_autotest_result(void) { return ui.autotest_result; }

/* ---- replies ---- */

static void copy_text(const tsw_json_document *document, long object, const char *key, char *out, size_t capacity) {
    long node = tsw_json_object_find(document, (size_t)object, key);
    if (node < 0 || tsw_json_string_copy(document, node, out, capacity) < 0) out[0] = '\0';
}

static double read_number(const tsw_json_document *document, long object, const char *key) {
    uint64_t value = 0;
    long node = tsw_json_object_find(document, (size_t)object, key);
    if (node >= 0) tsw_json_unsigned(document, node, &value);
    return (double)value;
}

static int read_flag(const tsw_json_document *document, long object, const char *key) {
    long node = tsw_json_object_find(document, (size_t)object, key);
    return node >= 0 && document->nodes[node].type == TSW_JSON_TRUE;
}

static void read_downloads(const tsw_json_document *document) {
    long list = tsw_json_object_find(document, 0, "downloads");
    ui.download_count = 0;
    for (size_t i = 0; list >= 0 && i < document->nodes[list].child_count && ui.download_count < UI_MAX_DOWNLOADS; i++) {
        long job = tsw_json_child(document, (size_t)list, i);
        ui_download *download = &ui.downloads[ui.download_count++];
        download->id = (unsigned)read_number(document, job, "id");
        copy_text(document, job, "state", download->state, sizeof download->state);
        copy_text(document, job, "name", download->name, sizeof download->name);
        copy_text(document, job, "licence", download->licence, sizeof download->licence);
        copy_text(document, job, "error", download->error, sizeof download->error);
        copy_text(document, job, "output", download->output, sizeof download->output);
        download->files = (unsigned)read_number(document, job, "files");
        download->total = read_number(document, job, "total");
        download->done = read_number(document, job, "done");
        download->rate = read_number(document, job, "rate");
    }
}

static void read_status(const tsw_json_document *document) {
    long seeding = tsw_json_object_find(document, 0, "seeding");
    ui.status_loaded = 1;
    ui.notice_acknowledged = read_flag(document, 0, "notice_acknowledged");
    copy_text(document, 0, "downloads_dir", ui.downloads_dir, sizeof ui.downloads_dir);
    if (seeding < 0) return;
    ui.seeding_running = read_flag(document, seeding, "running");
    ui.seeding_files = (int)read_number(document, seeding, "files");
    ui.seeding_port = (int)read_number(document, seeding, "port");
    copy_text(document, seeding, "error", ui.seeding_error, sizeof ui.seeding_error);
}

static void read_settings(const tsw_json_document *document) {
    ui_settings *s = &ui.settings;
    s->seeding = read_flag(document, 0, "seeding");
    s->dht = read_flag(document, 0, "dht");
    s->lsd = read_flag(document, 0, "lsd");
    s->map_port = read_flag(document, 0, "map_port");
    s->public_bootstrap = read_flag(document, 0, "public_bootstrap");
    s->upload_kib = (int)(read_number(document, 0, "upload_rate") / 1024);
    s->download_kib = (int)(read_number(document, 0, "download_rate") / 1024);
    s->monthly_gib = (int)(read_number(document, 0, "monthly_upload") / (1024.0 * 1024 * 1024));
    s->listen_port = (int)read_number(document, 0, "listen_port");
    s->max_active = (int)read_number(document, 0, "max_active");
    char mode[8] = "";
    copy_text(document, 0, "mode", mode, sizeof mode);
    s->mode = 0;
    for (int i = 0; i < 3; i++)
        if (strcmp(mode, mode_names[i]) == 0) s->mode = i;
    ui.settings_loaded = 1;
}

/* Joins the reply's magnet links, one per line, and puts them on the clipboard (the autotest only counts them). */
static void copy_magnets(const tsw_json_document *document) {
    long list = tsw_json_object_find(document, 0, "magnets");
    size_t used = 0, count = 0;
    ui.clipboard[0] = '\0';
    for (size_t i = 0; list >= 0 && i < document->nodes[list].child_count; i++) {
        long item = tsw_json_child(document, (size_t)list, i);
        int written = tsw_json_string_copy(document, item, ui.clipboard + used + (used ? 1 : 0),
                                           sizeof ui.clipboard - used - (used ? 1 : 0));
        if (written < 0) break;
        if (used) ui.clipboard[used] = '\n';
        used += (size_t)written + (used ? 1 : 0);
        count++;
    }
    unsigned missing = (unsigned)read_number(document, 0, "missing");
    if (count == 0) {
        snprintf(ui.message, sizeof ui.message, "No magnet link yet: the file's root is not known until it is seeded");
        return;
    }
    if (ui.autotest_link[0]) ui.autotest_copied = (int)count;
    else eli_set_clipboard_text(ui.clipboard);
    snprintf(ui.message, sizeof ui.message, "Copied %zu magnet link%s%s", count, count == 1 ? "" : "s",
             missing ? " (some files have no root yet)" : "");
}

void tswarm_ui_on_response(int request_id, int status, const char *body, size_t length) {
    if (request_id < 1 || request_id > REQUEST_MAGNETS) return;
    ui.waiting[request_id] = 0;
    if (request_id == REQUEST_STATUS) ui.connected = status == 200;
    tsw_json_document document = { ui_nodes, UI_MAX_NODES, 0 };
    int parsed = tsw_json_parse((const uint8_t *)body, length, &document) == 0 && ui_nodes[0].type == TSW_JSON_OBJECT;
    if (status >= 300 || !parsed) {
        char reason[200] = "";
        if (parsed) copy_text(&document, 0, "error", reason, sizeof reason);
        snprintf(ui.message, sizeof ui.message, "%s", status == 0 ? "tswarmd is not answering" : reason[0] ? reason : "request refused");
        if (request_id == REQUEST_ADD && ui.autotest_link[0]) ui.autotest_result = -1;
        return;
    }
    if (request_id == REQUEST_STATUS) read_status(&document);
    else if (request_id == REQUEST_DOWNLOADS) read_downloads(&document);
    else if (request_id == REQUEST_SETTINGS || request_id == REQUEST_SAVE) read_settings(&document);
    else if (request_id == REQUEST_MAGNETS) copy_magnets(&document);
    else if (request_id == REQUEST_ADD) {
        ui.message[0] = '\0';
        ui.link[0] = '\0';
        if (ui.autotest_link[0]) ui.autotest_id = (unsigned)read_number(&document, 0, "id");
    }
    if (request_id == REQUEST_ADD || request_id == REQUEST_ACTION || request_id == REQUEST_SAVE) ui.next_poll = 0;
}

/* ---- actions (buttons and the autotest share these) ---- */

static void add_link(const char *link) {
    tsw_byte_buffer body;
    tsw_byte_buffer_init(&body);
    tsw_json_writer writer;
    tsw_json_writer_init(&writer, &body);
    tsw_json_begin_object(&writer);
    tsw_json_key(&writer, "link");
    tsw_json_string(&writer, link);
    tsw_json_end(&writer);
    tsw_byte_buffer_append(&body, "", 1);
    if (tsw_json_writer_status(&writer) == 0 && !body.out_of_memory) request(REQUEST_ADD, "POST", "/api/downloads", (const char *)body.bytes);
    tsw_byte_buffer_free(&body);
}

static void job_action(unsigned id, const char *action) {
    char path[96];
    snprintf(path, sizeof path, "/api/downloads/%u/%s", id, action);
    request(REQUEST_ACTION, "POST", path, "{}");
}

static void copy_magnet_links(unsigned id) {
    char path[96];
    snprintf(path, sizeof path, "/api/downloads/%u/magnets", id);
    request(REQUEST_MAGNETS, "GET", path, NULL);
}

static void save_settings(int acknowledge_notice) {
    const ui_settings *s = &ui.settings;
    char body[512];
    if (acknowledge_notice) snprintf(body, sizeof body, "{\"notice_acknowledged\":true}");
    else snprintf(body, sizeof body,
                  "{\"seeding\":%s,\"dht\":%s,\"lsd\":%s,\"map_port\":%s,\"public_bootstrap\":%s,\"upload_rate\":%llu,"
                  "\"download_rate\":%llu,\"monthly_upload\":%llu,\"listen_port\":%d,\"max_active\":%d,\"mode\":\"%s\"}",
                  s->seeding ? "true" : "false", s->dht ? "true" : "false", s->lsd ? "true" : "false",
                  s->map_port ? "true" : "false", s->public_bootstrap ? "true" : "false",
                  (unsigned long long)(s->upload_kib > 0 ? s->upload_kib : 0) * 1024ull,
                  (unsigned long long)(s->download_kib > 0 ? s->download_kib : 0) * 1024ull,
                  (unsigned long long)(s->monthly_gib > 0 ? s->monthly_gib : 0) * 1024ull * 1024ull * 1024ull,
                  s->listen_port, s->max_active, mode_names[s->mode >= 0 && s->mode <= 2 ? s->mode : 0]);
    request(REQUEST_SAVE, "POST", "/api/settings", body);
}

static void poll_api(double now) {
    if (now < ui.next_poll) return;
    ui.next_poll = now + UI_POLL_SECONDS;
    if (!ui.waiting[REQUEST_STATUS]) request(REQUEST_STATUS, "GET", "/api/status", NULL);
    if (!ui.waiting[REQUEST_DOWNLOADS]) request(REQUEST_DOWNLOADS, "GET", "/api/downloads", NULL);
    if (!ui.settings_loaded && !ui.waiting[REQUEST_SETTINGS]) request(REQUEST_SETTINGS, "GET", "/api/settings", NULL);
}

/* The autotest walks the same paths as a user: Add, then Accept when the licence is shown. */
static void run_autotest(void) {
    if (!ui.autotest_link[0] || ui.autotest_result != 0 || !ui.connected) return;
    if (!ui.autotest_id) {
        if (!ui.waiting[REQUEST_ADD]) add_link(ui.autotest_link);
        return;
    }
    for (int i = 0; i < ui.download_count; i++) {
        ui_download *download = &ui.downloads[i];
        if (download->id != ui.autotest_id) continue;
        if (strcmp(download->state, "awaiting-accept") == 0 && !ui.waiting[REQUEST_ACTION]) job_action(download->id, "accept");
        if (strcmp(download->state, "done") == 0 && !ui.autotest_copied && !ui.waiting[REQUEST_MAGNETS]) copy_magnet_links(download->id);
        if (strcmp(download->state, "done") == 0 && ui.autotest_copied > 0) ui.autotest_result = 1;   /* done and its magnets copied */
        if (strcmp(download->state, "failed") == 0) ui.autotest_result = -1;
    }
}

/* ---- screens ---- */

static void format_size(double bytes, char *out, size_t capacity) {
    if (bytes >= 1e9) snprintf(out, capacity, "%.2f GB", bytes / 1e9);
    else if (bytes >= 1e6) snprintf(out, capacity, "%.1f MB", bytes / 1e6);
    else snprintf(out, capacity, "%.0f KB", bytes / 1e3);
}

static const eli_vec4 COLOR_ERROR = { 1.0f, 0.45f, 0.4f, 1.0f };
static const eli_vec4 COLOR_NOTE = { 0.95f, 0.8f, 0.35f, 1.0f };

static void download_row(ui_download *download) {
    char done[32], total[32], rate[32], overlay[96];
    format_size(download->done, done, sizeof done);
    format_size(download->total, total, sizeof total);
    format_size(download->rate, rate, sizeof rate);
    eli_push_id_int((int)download->id);
    eli_text("%s", download->name);
    eli_same_line(0.0f, -1.0f);
    eli_text_disabled("(%s)", download->state);
    int awaiting = strcmp(download->state, "awaiting-accept") == 0;
    if (awaiting) {
        eli_text_colored(COLOR_NOTE, "Licence: %s", download->licence);
        eli_text("%u files, %s. Download under this licence?", download->files, total);
        if (eli_button("Accept and download")) job_action(download->id, "accept");
        eli_same_line(0.0f, -1.0f);
        if (eli_button("Cancel")) job_action(download->id, "remove");
    } else {
        float fraction = download->total > 0 ? (float)(download->done / download->total) : 0.0f;
        snprintf(overlay, sizeof overlay, "%s of %s%s%s", done, total, download->rate > 0 ? ", per second " : "",
                 download->rate > 0 ? rate : "");
        eli_progress_bar(fraction, eli_make_vec2(-1.0f, 0.0f), overlay);
        int running = strcmp(download->state, "downloading") == 0 || strcmp(download->state, "queued") == 0;
        int stopped = strcmp(download->state, "paused") == 0 || strcmp(download->state, "failed") == 0;
        if (running && eli_button("Pause")) job_action(download->id, "pause");
        if (stopped && eli_button("Resume")) job_action(download->id, "resume");
        if (running || stopped) eli_same_line(0.0f, -1.0f);
        if (eli_button("Remove")) job_action(download->id, "remove");
        if (strcmp(download->state, "done") == 0) {
            eli_same_line(0.0f, -1.0f);
            if (eli_button(download->files > 1 ? "Copy magnet links" : "Copy magnet link")) copy_magnet_links(download->id);
            eli_same_line(0.0f, -1.0f);
            eli_text_disabled("verified, in %s", download->output);
        }
    }
    if (download->error[0]) eli_text_colored(COLOR_ERROR, "%s", download->error);
    eli_separator();
    eli_pop_id();
}

static void downloads_tab(void) {
    eli_set_next_item_width(-80.0f);
    bool entered = eli_input_text_with_hint("##link", "tswarm:m/... or tswarm:f/... link", ui.link, sizeof ui.link,
                                            ELI_INPUT_TEXT_ENTER_RETURNS_TRUE, NULL, NULL);
    eli_same_line(0.0f, -1.0f);
    if ((eli_button("Add") || entered) && ui.link[0]) add_link(ui.link);
    eli_separator();
    if (ui.download_count == 0) eli_text_disabled("No downloads yet. Paste a link above.");
    for (int i = 0; i < ui.download_count; i++) download_row(&ui.downloads[i]);
}

static void seeding_tab(void) {
    if (!ui.settings.seeding || ui.settings.mode != 0) eli_text("Seeding is off (Settings).");
    else if (ui.seeding_running) eli_text("Seeding %d files on port %d.", ui.seeding_files, ui.seeding_port);
    else eli_text_disabled("Nothing to seed yet: finished downloads are shared here.");
    if (ui.seeding_error[0]) eli_text_colored(COLOR_ERROR, "%s", ui.seeding_error);
    eli_text("Upload cap: %s", ui.settings.upload_kib ? "" : "none");
    if (ui.settings.upload_kib) {
        eli_same_line(0.0f, -1.0f);
        eli_text("%d KiB/s", ui.settings.upload_kib);
    }
    eli_text("Monthly upload cap: %d GiB (0: none)", ui.settings.monthly_gib);
    eli_separator();
    for (int i = 0; i < ui.download_count; i++)
        if (strcmp(ui.downloads[i].state, "done") == 0) eli_bullet_text("%s", ui.downloads[i].name);
}

static void settings_tab(void) {
    ui_settings *s = &ui.settings;
    if (!ui.settings_loaded) {
        eli_text_disabled("Loading...");
        return;
    }
    eli_text("Privacy mode");
    eli_radio_button_int("Seed (share what you download, within the caps)", &s->mode, 0);
    eli_radio_button_int("Leech only (look up peers, never announce or seed)", &s->mode, 1);
    eli_radio_button_int("Web only (no peers; web seeds only)", &s->mode, 2);
    eli_checkbox("Seed finished downloads", &s->seeding);
    eli_checkbox("DHT (find peers on the internet)", &s->dht);
    eli_checkbox("Public DHT bootstrap routers", &s->public_bootstrap);
    eli_checkbox("LAN discovery (LSD)", &s->lsd);
    eli_checkbox("Port mapping on the router (UPnP / NAT-PMP / PCP)", &s->map_port);
    eli_input_int("Upload cap, KiB/s (0: none)", &s->upload_kib, 64, 1024, 0);
    eli_input_int("Download cap, KiB/s (0: none)", &s->download_kib, 64, 1024, 0);
    eli_input_int("Monthly upload cap, GiB (0: none)", &s->monthly_gib, 1, 10, 0);
    eli_input_int("Listen port", &s->listen_port, 1, 100, 0);
    eli_input_int("Downloads at once", &s->max_active, 1, 1, 0);
    if (eli_button("Save")) save_settings(0);
    eli_text_disabled("Downloads go to %s", ui.downloads_dir);
}

static void first_use_notice(void) {
    if (!ui.status_loaded || ui.notice_acknowledged) return;
    eli_open_popup("Before you start", 0);
    if (eli_begin_popup_modal("Before you start", NULL, ELI_WINDOW_AUTO_RESIZE)) {
        eli_text("TensorSwarm shares what you download with other people.");
        eli_text("Peers see your IP address and which files you hold.");
        eli_text("Finished downloads are seeded by default, within the caps in Settings.");
        eli_text("Seeding, the DHT and LAN discovery can be turned off in Settings,");
        eli_text("which also has leech-only and web-only modes.");
        eli_text("Every byte is checked against the publisher's hash before it is kept.");
        if (eli_button("I understand")) {
            ui.notice_acknowledged = 1;
            save_settings(1);
            eli_close_current_popup();
        }
        eli_end_popup();
    }
}

void tswarm_ui_frame(double now_seconds) {
    eli_io *io = eli_get_io();
    eli_set_next_window_pos(eli_make_vec2(0.0f, 0.0f), ELI_COND_ALWAYS, eli_make_vec2(0.0f, 0.0f));
    eli_set_next_window_size(io->display_size, ELI_COND_ALWAYS);
    eli_begin("TensorSwarm", NULL, ELI_WINDOW_NO_DECORATION | ELI_WINDOW_NO_MOVE | ELI_WINDOW_NO_SAVED_SETTINGS);
    if (!ui.have_token) {
        eli_text("TensorSwarm");
        eli_text_wrapped("Open this page with the link from `tswarm daemon url` (it carries the access token).");
        eli_end();
        return;
    }
    poll_api(now_seconds);
    run_autotest();
    eli_text("TensorSwarm");
    eli_same_line(0.0f, -1.0f);
    if (!ui.connected) eli_text_colored(COLOR_ERROR, "(tswarmd is not answering)");
    else eli_text_disabled("(%d downloads, seeding %d files)", ui.download_count, ui.seeding_running ? ui.seeding_files : 0);
    if (ui.message[0]) eli_text_colored(COLOR_ERROR, "%s", ui.message);
    if (eli_begin_tab_bar("screens", 0)) {
        if (eli_begin_tab_item("Downloads", NULL, 0)) {
            downloads_tab();
            eli_end_tab_item();
        }
        if (eli_begin_tab_item("Seeding", NULL, 0)) {
            seeding_tab();
            eli_end_tab_item();
        }
        if (eli_begin_tab_item("Settings", NULL, 0)) {
            settings_tab();
            eli_end_tab_item();
        }
        eli_end_tab_bar();
    }
    first_use_notice();
    eli_end();
}
