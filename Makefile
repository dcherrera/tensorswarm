# SPDX-License-Identifier: AGPL-3.0-or-later
# TensorSwarm — build the library, the CLI and the host tests. Portable C11; x86-64-v2 baseline (no AVX).
CC      ?= cc
CFLAGS  ?= -O2 -g
override CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE -MMD -MP -pthread
BUILD   := build

# Ingot codec from the pinned foundry submodule (spec D6): only ingot/ core, codec and container sources, built with
# foundry's own flags (third-party code: its warnings are foundry's to fix, upstream).
FOUNDRY        := third_party/foundry
FOUNDRY_CFLAGS := -std=c11 -O2 -g -I$(FOUNDRY) -D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -pthread -MMD -MP
INGOT_SOURCES  := $(addprefix $(FOUNDRY)/ingot/, \
                  core/ingot_error.c core/ingot_hash.c core/ingot_parallel.c core/ingot_rans.c core/ingot_input.c \
                  core/ingot_ggml.c codec/ingot_block.c codec/ingot_plain.c codec/ingot_delta.c codec/ingot_fcoder.c \
                  codec/ingot_qtensor.c codec/ingot_q8.c codec/ingot_kquant.c codec/ingot_kquant_fields.c \
                  codec/ingot_blockdelta.c codec/ingot_predict.c codec/ingot_predict_plan.c codec/ingot_match.c \
                  codec/ingot_match_plan.c codec/ingot_match_search.c codec/ingot_tensor_codec.c \
                  container/ingot_header.c container/ingot_layout.c container/ingot_writer.c \
                  container/ingot_writer_tensor.c container/ingot_predict_rules.c container/ingot_writer_match.c \
                  container/ingot_match_pools.c container/ingot_reader.c container/ingot_stream.c \
                  container/ingot_base.c container/ingot_dirtail.c) \
                  $(FOUNDRY)/tt/convert/ft_sha256.c $(FOUNDRY)/safetensors/safetensors.c
INGOT_OBJECTS  := $(INGOT_SOURCES:%.c=$(BUILD)/%.o)
INGOT_LIBRARY  := $(BUILD)/libingot.a
INGOT_CLI      := $(BUILD)/ingot

LIB_SOURCES := src/hash/tsw_sha256.c src/hash/tsw_hex.c src/hash/tsw_merkle.c src/hash/tsw_piece_tree.c \
               src/buffer/tsw_byte_buffer.c src/bencode/tsw_bencode.c src/record/tsw_file_record.c src/record/tsw_record_cache.c src/record/tsw_torrent_file.c \
               src/wire/tsw_wire_message.c src/wire/tsw_extended_handshake.c src/wire/tsw_peer_id.c \
               src/net/tsw_tcp_socket.c src/transfer/tsw_seeder.c src/transfer/tsw_peer_source.c \
               src/transfer/tsw_webseed_source.c src/transfer/tsw_fetch_resume.c src/transfer/tsw_fetch.c src/transfer/tsw_piece_picker.c src/transfer/tsw_root_blacklist.c \
               src/dht/tsw_dht_address.c src/dht/tsw_dht_node_id.c src/dht/tsw_dht_message.c \
               src/dht/tsw_dht_routing_table.c src/dht/tsw_dht_lookup.c src/dht/tsw_dht_peer_store.c src/dht/tsw_dht.c \
               src/dht/tsw_dht_state_file.c src/dht/tsw_dht_runner.c \
               src/json/tsw_json.c src/net/tsw_http_get.c src/manifest/tsw_file_type.c src/manifest/tsw_manifest.c \
               src/manifest/tsw_link.c src/manifest/tsw_hf_listing.c src/wire/tsw_get_message.c \
               src/transfer/tsw_manifest_fetch.c src/net/tsw_clock.c src/transfer/tsw_rate_limiter.c src/transfer/tsw_choker.c \
               src/transfer/tsw_seed_caps.c src/transfer/tsw_peer_pool.c src/wire/tsw_pex_message.c src/wire/tsw_metadata_message.c src/net/tsw_lsd_message.c \
               src/net/tsw_lsd.c src/wire/tsw_holepunch_message.c src/transfer/tsw_relay.c src/transfer/tsw_relay_link.c src/utp/tsw_utp_packet.c src/utp/tsw_utp_connection.c src/utp/tsw_utp.c \
               src/net/tsw_http_client.c src/nat/tsw_natpmp.c src/nat/tsw_gateway.c src/nat/tsw_upnp.c src/nat/tsw_port_mapper.c
LIB_SOURCES += src/json/tsw_json_writer.c src/control/tsw_control_request.c src/control/tsw_control_auth.c src/control/tsw_control_client.c

# tswarmd (spec §14.1): the API, jobs, seeder and store (also built into fuzz_control), the server, main.
DAEMON_SOURCES := src/daemon/tswarmd_jobs.c src/daemon/tswarmd_seeding.c src/daemon/tswarmd_store.c src/daemon/tswarmd_api.c src/daemon/tswarmd_magnets.c
DAEMON         := $(BUILD)/tswarmd
LIB_SOURCES += src/crypto/tsw_random.c src/crypto/tsw_hybrid_signature.c src/publisher/tsw_signature_object.c src/publisher/tsw_key_set.c \
               src/publisher/tsw_release_record.c src/publisher/tsw_key_file.c src/publisher/tsw_release_store.c

# Reviewed crypto, vendored and pinned (NOTICE, spec §18.1): Monocypher 4.0.3 (Ed25519) and mldsa-native v2.1.0
# (ML-DSA-65, portable C only), built with their own flags like the foundry code.
MLDSA          := third_party/mldsa-native/mldsa
MLDSA_FLAGS    := -I$(MLDSA) -Isrc/crypto '-DMLD_CONFIG_FILE="tsw_mldsa_config.h"'
CRYPTO_SOURCES := third_party/monocypher/monocypher.c third_party/monocypher/monocypher-ed25519.c $(MLDSA)/mldsa_native.c
CRYPTO_OBJECTS := $(CRYPTO_SOURCES:%.c=$(BUILD)/%.o)
LIB_OBJECTS := $(LIB_SOURCES:%.c=$(BUILD)/%.o)
LIBRARY     := $(BUILD)/libtensorswarm.a
CLI         := $(BUILD)/tswarm
TESTS       := $(BUILD)/test_sha256 $(BUILD)/test_merkle $(BUILD)/test_piece_tree $(BUILD)/test_bencode $(BUILD)/test_wire $(BUILD)/test_dht $(BUILD)/test_dht_network $(BUILD)/test_manifest $(BUILD)/test_link_json \
               $(BUILD)/test_seed_policy $(BUILD)/test_piece_picker $(BUILD)/test_record_cache $(BUILD)/test_discovery $(BUILD)/test_utp $(BUILD)/test_nat $(BUILD)/test_holepunch $(BUILD)/test_control $(BUILD)/test_daemon $(BUILD)/test_publisher

all: $(LIBRARY) $(CLI) $(DAEMON)

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIBRARY): $(LIB_OBJECTS) $(CRYPTO_OBJECTS)
	ar rcs $@ $^

$(CRYPTO_OBJECTS): $(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) -std=c11 -O2 -g $(MLDSA_FLAGS) -MMD -MP -c $< -o $@

# Files that include mldsa-native headers need its configuration.
$(BUILD)/src/crypto/tsw_hybrid_signature.o $(BUILD)/test/host/test_publisher.o: override CFLAGS += $(MLDSA_FLAGS)

$(CLI): $(BUILD)/src/cli/tswarm_main.o $(BUILD)/src/cli/tswarm_dht_commands.o $(BUILD)/src/cli/tswarm_manifest_commands.o $(BUILD)/src/cli/tswarm_magnet_command.o \
          $(BUILD)/src/cli/tswarm_model_commands.o $(BUILD)/src/cli/tswarm_seed_options.o $(BUILD)/src/cli/tswarm_privacy.o $(BUILD)/src/cli/tswarm_progress.o \
          $(BUILD)/src/cli/tswarm_daemon_client.o $(BUILD)/src/cli/tswarm_publisher_commands.o $(LIBRARY) \
          $(BUILD)/src/ingot/tsw_ingot_decode.o $(INGOT_LIBRARY)
	$(CC) $(CFLAGS) $^ -lm -o $@

$(DAEMON): $(DAEMON_SOURCES:%.c=$(BUILD)/%.o) $(BUILD)/src/daemon/tswarmd_server.o $(BUILD)/src/daemon/tswarmd_main.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

# The Ingot glue includes foundry headers; only the CLI links it (with libingot).
$(BUILD)/src/ingot/tsw_ingot_decode.o: override CFLAGS += -I$(FOUNDRY)

$(BUILD)/test_%: $(BUILD)/test/host/test_%.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/test_daemon: $(BUILD)/test/host/test_daemon.o $(DAEMON_SOURCES:%.c=$(BUILD)/%.o) $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/test_libtorrent_roots: $(BUILD)/test/host/test_libtorrent_roots.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/tsw_test_flip_proxy: $(BUILD)/test/host/tsw_test_flip_proxy.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/tsw_test_impersonate_proxy: $(BUILD)/test/host/tsw_test_impersonate_proxy.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/tsw_test_flood: $(BUILD)/test/host/tsw_test_flood.o
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/tsw_test_fake_gateway: $(BUILD)/test/host/tsw_test_fake_gateway.o
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD)/tsw_test_metadata_client: $(BUILD)/test/host/tsw_test_metadata_client.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

test: $(TESTS) $(CLI) $(DAEMON) $(INGOT_CLI) $(BUILD)/tsw_test_safetensors $(BUILD)/tsw_test_flip_proxy $(BUILD)/tsw_test_impersonate_proxy $(BUILD)/test_libtorrent_roots \
      $(BUILD)/tsw_test_flood $(BUILD)/tsw_test_fake_gateway $(BUILD)/tsw_test_metadata_client
	@set -e; for t in $(TESTS); do $$t $(BUILD); done
	@$(BUILD)/test_libtorrent_roots test/reference/libtorrent
	@sh test/host/test_merkle_reference.sh $(CLI) $(BUILD)/test_fixtures
	@sh test/host/test_fetch_local.sh $(CLI) $(BUILD)/tsw_test_flip_proxy $(BUILD)/test_fetch $(BUILD)/tsw_test_impersonate_proxy
	@sh test/host/test_privacy_local.sh $(CLI) $(BUILD)/test_privacy_local
	@sh test/host/test_record_cache_local.sh $(CLI) $(BUILD)/test_record_cache_local
	@sh test/host/test_magnet_local.sh $(CLI) $(BUILD)/tsw_test_metadata_client $(BUILD)/test_magnet_local
	@sh test/host/test_dht_local.sh $(CLI) $(BUILD)/test_dht_local
	@sh test/host/test_manifest_cli.sh $(CLI) $(BUILD)/test_manifest_cli
	@sh test/host/test_model_local.sh $(CLI) $(BUILD)/tsw_test_flip_proxy $(BUILD)/test_model_local
	@sh test/host/test_ingot_local.sh $(CLI) $(INGOT_CLI) $(BUILD)/tsw_test_safetensors $(BUILD)/test_ingot_local
	@sh test/host/test_seed_limits.sh $(CLI) $(BUILD)/tsw_test_flood $(BUILD)/test_seed_limits
	@sh test/host/test_discovery_local.sh $(CLI) $(BUILD)/test_discovery_local
	@sh test/host/test_utp_local.sh $(CLI) $(BUILD)/test_utp_local
	@sh test/host/test_portmap_local.sh $(CLI) $(BUILD)/tsw_test_fake_gateway $(BUILD)/test_portmap_local
	@sh test/host/test_holepunch_local.sh $(CLI) $(BUILD)/test_holepunch_local
	@sh test/host/test_daemon_local.sh $(CLI) $(DAEMON) $(BUILD)/tsw_test_flood $(BUILD)/test_daemon_local
	@sh test/host/test_publisher_local.sh $(CLI) $(BUILD)/tsw_test_flip_proxy $(BUILD)/test_publisher_local

clean:
	rm -rf $(BUILD)

.PHONY: all test clean

# UI (spec §14.1): one C + elimgui program, built twice. Not part of `all` (the weak host needs neither toolchain).
# ui-web: clang with the wasm32 target + wasm-ld (macOS: Homebrew llvm). ui-native: SDL3 (pkg-config sdl3).
ELIMGUI      := third_party/elimgui
WASM_CC      ?= $(firstword $(wildcard /opt/homebrew/opt/llvm/bin/clang /usr/local/opt/llvm/bin/clang) clang)
UI_DIR       := $(BUILD)/ui
UI_WEB_FILES := $(UI_DIR)/tswarm_ui.wasm $(UI_DIR)/index.html $(UI_DIR)/tswarm_ui.js $(UI_DIR)/elimgui.js
UI_NATIVE    := $(BUILD)/tswarm-ui
UI_OBJC      := $(if $(filter Darwin,$(shell uname -s)),-lobjc -framework QuartzCore -framework CoreGraphics)

ui-web: $(UI_WEB_FILES)
ui-native: $(UI_NATIVE)

$(UI_DIR)/tswarm_ui.wasm: ui/tswarm_ui_web.c ui/tswarm_ui.c ui/tswarm_ui.h src/json/tsw_json.c src/json/tsw_json_writer.c \
                          src/buffer/tsw_byte_buffer.c
	@mkdir -p $(UI_DIR)
	$(WASM_CC) --target=wasm32 -nostdlib -Os -std=c11 -I$(ELIMGUI)/vendor/jaclibc/include -I$(ELIMGUI)/include \
	    -I$(ELIMGUI)/vendor -I$(ELIMGUI)/examples/demo -Wl,--no-entry -Wl,--export-dynamic \
	    ui/tswarm_ui_web.c src/json/tsw_json.c src/json/tsw_json_writer.c src/buffer/tsw_byte_buffer.c -o $@

$(UI_DIR)/%: ui/web/%
	@mkdir -p $(UI_DIR)
	cp $< $@

$(UI_DIR)/elimgui.js: $(ELIMGUI)/web/elimgui.js
	@mkdir -p $(UI_DIR)
	cp $< $@

$(UI_NATIVE): ui/tswarm_ui_native.c ui/tswarm_ui.c ui/tswarm_ui.h $(LIBRARY)
	$(CC) -std=c11 -O2 -g -Wall -Wextra -DELI_SHARED_STATE -DELI_DRAW_IDX_32 -I$(ELIMGUI)/include -I$(ELIMGUI)/vendor \
	    -I$(ELIMGUI)/backends $(shell pkg-config --cflags sdl3) ui/tswarm_ui_native.c ui/tswarm_ui.c $(LIBRARY) \
	    $(shell pkg-config --libs sdl3) $(UI_OBJC) -lm -o $@

# The Phase 6 gate: WASM UI in a headless browser, native UI (when built), against a local tswarmd.
test-ui: all ui-web
	@sh test/host/test_ui_local.sh $(CLI) $(DAEMON) $(UI_DIR) $(if $(wildcard $(UI_NATIVE)),$(UI_NATIVE),-) $(BUILD)/test_ui_local

.PHONY: ui-web ui-native test-ui
-include $(shell find $(BUILD) -name '*.d' 2>/dev/null)

# Fuzz targets: every parser of untrusted bytes, under ASan + UBSan (CODING.md, Security).
# The standalone driver; test/fuzz/long_fuzz.sh empties it and sets FUZZ_ENGINE=-fsanitize=fuzzer (libFuzzer).
FUZZ_DRIVER  ?= test/fuzz/tsw_fuzz_driver.c
FUZZ_ENGINE  ?=
FUZZ_FLAGS   := -std=c11 -g -O1 -D_POSIX_C_SOURCE=200809L -D_DARWIN_C_SOURCE -pthread $(MLDSA_FLAGS) \
                -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer $(FUZZ_ENGINE)
FUZZ_TARGETS := $(BUILD)/fuzz_bencode $(BUILD)/fuzz_wire_message $(BUILD)/fuzz_dht $(BUILD)/fuzz_manifest \
                $(BUILD)/fuzz_link $(BUILD)/fuzz_json $(BUILD)/fuzz_tsw_get $(BUILD)/fuzz_metadata $(BUILD)/fuzz_ingot $(BUILD)/fuzz_lsd $(BUILD)/fuzz_pex $(BUILD)/fuzz_utp \
                $(BUILD)/fuzz_natpmp $(BUILD)/fuzz_upnp $(BUILD)/fuzz_holepunch $(BUILD)/fuzz_control \
                $(BUILD)/fuzz_key_set $(BUILD)/fuzz_release $(BUILD)/fuzz_signature
FUZZ_ITERATIONS ?= 200000

$(BUILD)/fuzz_%: test/fuzz/fuzz_%.c $(FUZZ_DRIVER) $(LIB_SOURCES) $(CRYPTO_SOURCES)
	@mkdir -p $(BUILD)
	$(CC) $(FUZZ_FLAGS) $^ -o $@

fuzz: $(FUZZ_TARGETS)
	@set -e; for t in $(FUZZ_TARGETS); do $$t $(FUZZ_ITERATIONS); done

.PHONY: fuzz

# The control API with the daemon's routes, jobs and store (no server, no children).
$(BUILD)/fuzz_control: test/fuzz/fuzz_control.c $(FUZZ_DRIVER) $(LIB_SOURCES) $(CRYPTO_SOURCES) $(DAEMON_SOURCES)
	@mkdir -p $(BUILD)
	$(CC) $(FUZZ_FLAGS) $^ -o $@


$(INGOT_OBJECTS): $(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(FOUNDRY_CFLAGS) -c $< -o $@

$(INGOT_LIBRARY): $(INGOT_OBJECTS)
	ar rcs $@ $^

# The encoder CLI, for tests and for making .ingot forms (tswarm only decodes).
$(INGOT_CLI): $(FOUNDRY)/ingot/cli/ingot_main.c $(FOUNDRY)/ingot/cli/ingot_cli_info.c $(INGOT_LIBRARY)
	$(CC) $(FOUNDRY_CFLAGS) $(filter %.c %.a,$^) -lm -o $@

$(BUILD)/tsw_test_safetensors: $(BUILD)/test/host/tsw_test_safetensors.o
	$(CC) $(CFLAGS) $^ -o $@

# The Ingot decoder as tswarm drives it, under ASan + UBSan (foundry sources, foundry flags).
$(BUILD)/fuzz_ingot: test/fuzz/fuzz_ingot.c test/fuzz/fuzz_ingot_seed.h $(FUZZ_DRIVER) src/ingot/tsw_ingot_decode.c \
                    src/hash/tsw_sha256.c $(INGOT_SOURCES)
	@mkdir -p $(BUILD)
	$(CC) -std=c11 -g -O1 -I$(FOUNDRY) -D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -pthread \
	      -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer $(FUZZ_ENGINE) \
	      test/fuzz/fuzz_ingot.c $(FUZZ_DRIVER) src/ingot/tsw_ingot_decode.c src/hash/tsw_sha256.c \
	      $(INGOT_SOURCES) -lm -o $@

# Regenerates the committed seeds of the Phase 5 fuzz targets.
$(BUILD)/tsw_fuzz_publisher_seeds: $(BUILD)/test/fuzz/tsw_fuzz_publisher_seeds.o $(LIBRARY)
	$(CC) $(CFLAGS) $^ -o $@

fuzz-publisher-seeds: $(BUILD)/tsw_fuzz_publisher_seeds
	$(BUILD)/tsw_fuzz_publisher_seeds > test/fuzz/fuzz_publisher_seed.h

.PHONY: fuzz-publisher-seeds
