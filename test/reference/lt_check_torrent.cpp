// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 David (Corey) Herrera
/**
 * @file lt_check_torrent.cpp
 * @brief Reference tool, not part of the product or the build: checks a `tswarm export-torrent` file in a stock v2
 *        client (libtorrent 2.x, the engine of qBittorrent and Deluge).
 *        Usage: lt_check_torrent verify <torrent> <dir>          the file in <dir> checks complete against the torrent
 *               lt_check_torrent [--utp-only] download <torrent> <dir> <ip:port> [seconds]
 *                                                               downloads into an empty <dir> from that peer only
 *               lt_check_torrent [--utp-only] magnet <magnet uri> <dir> <ip:port> [seconds]
 *                                                               the same, starting from the magnet alone (BEP 9)
 *        --utp-only turns TCP off in libtorrent (BEP 29 only) and succeeds only when no TCP connection was made.
 *        Prints one result line; exit 0 on success.
 *
 * @status None
 * @issues None
 * @todo None
 */

#include <libtorrent/alert_types.hpp>
#include <libtorrent/magnet_uri.hpp>
#include <libtorrent/session.hpp>
#include <libtorrent/torrent_handle.hpp>
#include <libtorrent/torrent_info.hpp>
#include <libtorrent/torrent_status.hpp>

#include <boost/asio/ip/address.hpp>

#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

namespace {

struct connection_counts {
    int utp = 0;     /* peer connections libtorrent opened or accepted over uTP */
    int other = 0;   /* over TCP or anything else */
};

lt::session_params quiet_session(bool utp_only) {
    lt::settings_pack pack;
    pack.set_bool(lt::settings_pack::enable_dht, false);
    pack.set_bool(lt::settings_pack::enable_lsd, false);
    pack.set_bool(lt::settings_pack::enable_upnp, false);
    pack.set_bool(lt::settings_pack::enable_natpmp, false);
    pack.set_str(lt::settings_pack::listen_interfaces, "127.0.0.1:0");
    pack.set_int(lt::settings_pack::alert_mask,
                 lt::alert_category::error | lt::alert_category::status | lt::alert_category::connect);
    if (utp_only) {   /* no TCP either way: the one peer can only be reached over uTP */
        pack.set_bool(lt::settings_pack::enable_outgoing_tcp, false);
        pack.set_bool(lt::settings_pack::enable_incoming_tcp, false);
        pack.set_bool(lt::settings_pack::enable_outgoing_utp, true);
        pack.set_bool(lt::settings_pack::enable_incoming_utp, true);
    }
    return lt::session_params(pack);
}

/* Waits until the torrent is seeding (every piece checked) or the time is up; with checking_only, also stops once
 * the file check is over (a verify of a damaged file then answers at once). Counts peer connections by transport. */
bool wait_for_seeding(lt::session &session, lt::torrent_handle &handle, int seconds, bool checking_only,
                      connection_counts *counts) {
    auto until = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (std::chrono::steady_clock::now() < until) {
        std::vector<lt::alert *> alerts;
        session.pop_alerts(&alerts);
        for (lt::alert *alert : alerts) {
            if (alert->category() & lt::alert_category::error) std::cerr << "libtorrent: " << alert->message() << "\n";
            if (auto *connect = lt::alert_cast<lt::peer_connect_alert>(alert)) {
                if (connect->socket_type == lt::socket_type_t::utp) counts->utp++;
                else counts->other++;
            }
        }
        lt::torrent_status status = handle.status();
        if (status.is_seeding && status.state == lt::torrent_status::seeding) return true;
        if (checking_only && status.state != lt::torrent_status::checking_files &&
            status.state != lt::torrent_status::checking_resume_data) return status.is_seeding;
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return false;
}

} // namespace

int main(int argc, char **argv) {
    bool utp_only = argc > 1 && std::strcmp(argv[1], "--utp-only") == 0;
    if (utp_only) {
        argv++;
        argc--;
    }
    std::string mode = argc > 1 ? argv[1] : "";
    bool fetch = mode == "download" || mode == "magnet";
    if (!((mode == "verify" && argc == 4 && !utp_only) || (fetch && (argc == 5 || argc == 6)))) {
        std::cerr << "usage: lt_check_torrent verify <torrent> <dir> | [--utp-only] download <torrent> <dir> <ip:port> "
                     "[seconds]\n"
                     "       lt_check_torrent [--utp-only] magnet <magnet uri> <dir> <ip:port> [seconds]\n";
        return 2;
    }
    lt::error_code error;
    lt::add_torrent_params params;
    if (mode == "magnet") {
        params = lt::parse_magnet_uri(argv[2], error);   /* no info dict: libtorrent fetches it over BEP 9 */
        if (error) {
            std::cout << "libtorrent refused the magnet: " << error.message() << "\n";
            return 1;
        }
    } else {
        params.ti = std::make_shared<lt::torrent_info>(std::string(argv[2]), error);
        if (error) {
            std::cout << "libtorrent refused the torrent: " << error.message() << "\n";
            return 1;
        }
    }
    lt::session session(quiet_session(utp_only));
    params.save_path = argv[3];
    lt::torrent_handle handle = session.add_torrent(params, error);
    if (error) {
        std::cout << "libtorrent cannot add the torrent: " << error.message() << "\n";
        return 1;
    }
    if (fetch) {
        std::string endpoint = argv[4];
        size_t colon = endpoint.rfind(':');
        auto address = boost::asio::ip::make_address(endpoint.substr(0, colon));
        handle.connect_peer(lt::tcp::endpoint(address, (unsigned short)std::stoi(endpoint.substr(colon + 1))));
    }
    int seconds = fetch && argc == 6 ? std::stoi(argv[5]) : 120;
    connection_counts counts;
    auto started = std::chrono::steady_clock::now();
    bool seeding = wait_for_seeding(session, handle, seconds, mode == "verify", &counts);
    bool transport_ok = !utp_only || (counts.utp > 0 && counts.other == 0);
    lt::torrent_status status = handle.status();
    std::shared_ptr<const lt::torrent_info> info = handle.torrent_file();
    std::cout << mode << ": " << (seeding ? "complete" : "incomplete") << ", " << status.total_done << " of "
              << (info ? info->total_size() : -1) << " bytes, " << status.total_payload_download
              << " downloaded, metadata " << (info ? "received" : "missing") << ", v2 infohash "
              << status.info_hashes.v2;
    if (fetch) {
        std::chrono::duration<double> elapsed = std::chrono::steady_clock::now() - started;
        std::cout << ", connections " << counts.utp << " uTP / " << counts.other << " TCP, " << elapsed.count() << " s";
    }
    std::cout << "\n";
    return seeding && transport_ok ? 0 : 1;
}
