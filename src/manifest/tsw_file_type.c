/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tsw_file_type.c
 * @brief Implementation of the path rules, the file-type allow-list and role guessing.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include "tsw_file_type.h"

#include <string.h>
#include <strings.h>

static const char *const role_names[TSW_ROLE_COUNT] = { "weights", "config", "tokenizer", "licence", "other" };

static int is_path_byte(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
           c == '-' || c == '/';
}

int tsw_path_is_safe(const char *path) {
    size_t length = strnlen(path, TSW_PATH_MAX_LENGTH + 1);
    if (length == 0 || length > TSW_PATH_MAX_LENGTH || path[0] == '/' || path[length - 1] == '/') return 0;
    const char *component = path;
    for (size_t i = 0; i <= length; i++) {
        if (i < length && !is_path_byte(path[i])) return 0;
        if (i == length || path[i] == '/') {
            size_t component_length = (size_t)(path + i - component);
            if (component_length == 0 || component[0] == '-') return 0;
            if (component_length == 1 && component[0] == '.') return 0;
            if (component_length == 2 && component[0] == '.' && component[1] == '.') return 0;
            component = path + i + 1;
        }
    }
    return 1;
}

static const char *last_component(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static const char *extension_of(const char *name) {
    const char *dot = strrchr(name, '.');
    return dot && dot != name ? dot : "";
}

/* LICENSE, LICENCE, COPYING, NOTICE, README, alone or with an extension (LICENSE.txt, LICENSE-MIT, README.md). */
static int is_licence_or_readme_name(const char *name) {
    static const char *const stems[] = { "LICENSE", "LICENCE", "COPYING", "NOTICE", "README" };
    for (size_t i = 0; i < sizeof stems / sizeof stems[0]; i++) {
        size_t stem_length = strlen(stems[i]);
        if (strncasecmp(name, stems[i], stem_length) == 0 &&
            (name[stem_length] == '\0' || name[stem_length] == '.' || name[stem_length] == '-' || name[stem_length] == '_'))
            return 1;
    }
    return 0;
}

int tsw_file_type_is_allowed(const char *path) {
    static const char *const allowed[] = { ".safetensors", ".gguf", ".ingot", ".json", ".txt", ".model", ".tiktoken",
                                           ".jinja", ".md" };
    const char *name = last_component(path);
    const char *extension = extension_of(name);
    for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; i++)
        if (strcasecmp(extension, allowed[i]) == 0) return 1;
    /* a licence name with any other extension (LICENSE.py) is refused */
    return is_licence_or_readme_name(name) && extension[0] == '\0';
}

tsw_file_role tsw_file_type_guess_role(const char *path) {
    const char *name = last_component(path);
    const char *extension = extension_of(name);
    static const char *const licence_stems[] = { "LICENSE", "LICENCE", "COPYING", "NOTICE" };
    for (size_t i = 0; i < sizeof licence_stems / sizeof licence_stems[0]; i++)
        if (strncasecmp(name, licence_stems[i], strlen(licence_stems[i])) == 0) return TSW_ROLE_LICENCE;
    if (strcasecmp(extension, ".safetensors") == 0 || strcasecmp(extension, ".gguf") == 0) return TSW_ROLE_WEIGHTS;
    if (strncasecmp(name, "tokenizer", 9) == 0 || strncasecmp(name, "vocab", 5) == 0 || strcasecmp(name, "merges.txt") == 0 ||
        strcasecmp(extension, ".model") == 0 || strcasecmp(extension, ".tiktoken") == 0 ||
        strncasecmp(name, "special_tokens", 14) == 0 || strncasecmp(name, "added_tokens", 12) == 0)
        return TSW_ROLE_TOKENIZER;
    if (strcasecmp(extension, ".json") == 0 || strcasecmp(extension, ".jinja") == 0) return TSW_ROLE_CONFIG;
    return TSW_ROLE_OTHER;
}

const char *tsw_file_role_name(tsw_file_role role) {
    return (unsigned)role < TSW_ROLE_COUNT ? role_names[role] : NULL;
}

int tsw_file_role_parse(const char *text, unsigned long length) {
    for (int role = 0; role < TSW_ROLE_COUNT; role++)
        if (strlen(role_names[role]) == length && memcmp(role_names[role], text, length) == 0) return role;
    return -1;
}
