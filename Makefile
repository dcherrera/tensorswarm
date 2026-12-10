# SPDX-License-Identifier: AGPL-3.0-or-later
# TensorSwarm — build the library, the CLI and the host tests. Portable C11; x86-64-v2 baseline (no AVX).
CC      ?= cc
CFLAGS  ?= -O2 -g
override CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE -MMD -MP -pthread
BUILD   := build

LIB_SOURCES := src/hash/tsw_sha256.c src/hash/tsw_hex.c src/hash/tsw_merkle.c \
               src/buffer/tsw_byte_buffer.c src/bencode/tsw_bencode.c src/record/tsw_file_record.c \
               src/wire/tsw_wire_message.c src/wire/tsw_extended_handshake.c src/wire/tsw_peer_id.c \
               src/net/tsw_tcp_socket.c src/transfer/tsw_seeder.c src/transfer/tsw_peer_source.c \
               src/transfer/tsw_webseed_source.c src/transfer/tsw_fetch_resume.c src/transfer/tsw_fetch.c src/transfer/tsw_root_blacklist.c \
               src/dht/tsw_dht_address.c src/dht/tsw_dht_node_id.c src/dht/tsw_dht_message.c \
               src/dht/tsw_dht_routing_table.c src/dht/tsw_dht_lookup.c src/dht/tsw_dht_peer_store.c src/dht/tsw_dht.c \
               src/dht/tsw_dht_state_file.c src/dht/tsw_dht_runner.c \
               src/json/tsw_json.c src/net/tsw_http_get.c src/manifest/tsw_file_type.c src/manifest/tsw_manifest.c \
               src/manifest/tsw_link.c src/manifest/tsw_hf_listing.c src/wire/tsw_get_message.c \
               src/transfer/tsw_manifest_fetch.c
LIB_OBJECTS := $(LIB_SOURCES:%.c=$(BUILD)/%.o)
LIBRARY     := $(BUILD)/libtensorswarm.a
CLI         := $(BUILD)/tswarm
TESTS       := $(BUILD)/test_sha256 $(BUILD)/test_merkle $(BUILD)/test_bencode $(BUILD)/test_wire $(BUILD)/test_dht $(BUILD)/test_dht_network $(BUILD)/test_manifest $(BUILD)/test_link_json

all: $(LIBRARY) $(CLI)

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIBRARY): $(LIB_OBJECTS)
	ar rcs $@ $^

$(CLI): $(BUILD)/src/cli/tswarm_main.o $(BUILD)/src/cli/tswarm_dht_commands.o $(BUILD)/src/cli/tswarm_manifest_commands.o \
          $(BUILD)/src/cli/tswarm_model_commands.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/test_%: $(BUILD)/test/host/test_%.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/test_libtorrent_roots: $(BUILD)/test/host/test_libtorrent_roots.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/tsw_test_flip_proxy: $(BUILD)/test/host/tsw_test_flip_proxy.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/tsw_test_impersonate_proxy: $(BUILD)/test/host/tsw_test_impersonate_proxy.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

test: $(TESTS) $(CLI) $(BUILD)/tsw_test_flip_proxy $(BUILD)/tsw_test_impersonate_proxy $(BUILD)/test_libtorrent_roots
	@set -e; for t in $(TESTS); do $$t; done
	@$(BUILD)/test_libtorrent_roots test/reference/libtorrent
	@sh test/host/test_merkle_reference.sh $(CLI) $(BUILD)/test_fixtures
	@sh test/host/test_fetch_local.sh $(CLI) $(BUILD)/tsw_test_flip_proxy $(BUILD)/test_fetch $(BUILD)/tsw_test_impersonate_proxy
	@sh test/host/test_dht_local.sh $(CLI) $(BUILD)/test_dht_local
	@sh test/host/test_manifest_cli.sh $(CLI) $(BUILD)/test_manifest_cli
	@sh test/host/test_model_local.sh $(CLI) $(BUILD)/tsw_test_flip_proxy $(BUILD)/test_model_local

clean:
	rm -rf $(BUILD)

.PHONY: all test clean
-include $(shell find $(BUILD) -name '*.d' 2>/dev/null)

# Fuzz targets: every parser of untrusted bytes, under ASan + UBSan (CODING.md, Security).
FUZZ_FLAGS   := -std=c11 -g -O1 -D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE -pthread \
                -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
FUZZ_TARGETS := $(BUILD)/fuzz_bencode $(BUILD)/fuzz_wire_message $(BUILD)/fuzz_dht $(BUILD)/fuzz_manifest \
                $(BUILD)/fuzz_link $(BUILD)/fuzz_json $(BUILD)/fuzz_tsw_get
FUZZ_ITERATIONS ?= 200000

$(BUILD)/fuzz_%: test/fuzz/fuzz_%.c test/fuzz/tsw_fuzz_driver.c $(LIB_SOURCES)
	@mkdir -p $(BUILD)
	$(CC) $(FUZZ_FLAGS) $^ -o $@

fuzz: $(FUZZ_TARGETS)
	@set -e; for t in $(FUZZ_TARGETS); do $$t $(FUZZ_ITERATIONS); done

.PHONY: fuzz
