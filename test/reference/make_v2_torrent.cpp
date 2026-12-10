// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 David (Corey) Herrera
/**
 * @file make_v2_torrent.cpp
 * @brief Reference tool, not part of the product or the build: writes a BitTorrent v2-only .torrent for one file
 *        with libtorrent (piece length 4 MiB), so our Merkle roots, piece layers and canonical infohash can be
 *        checked against the reference implementation. Usage: make_v2_torrent <file> <out.torrent>
 *
 * @status None
 * @issues None
 * @todo None
 */

#include <libtorrent/create_torrent.hpp>

#include <fstream>
#include <iostream>
#include <vector>

int main(int argc, char **argv) {
    if (argc != 3) {
        std::cerr << "usage: make_v2_torrent <file> <out.torrent>\n";
        return 2;
    }
    std::string path = argv[1];
    std::string parent = path.substr(0, path.find_last_of('/'));
    lt::create_torrent torrent(lt::list_files(path), 4 * 1024 * 1024, lt::create_torrent::v2_only);
    lt::set_piece_hashes(torrent, parent);
    std::vector<char> encoded = torrent.generate_buf();
    std::ofstream out(argv[2], std::ios::binary);
    out.write(encoded.data(), (std::streamsize)encoded.size());
    return out ? 0 : 1;
}
