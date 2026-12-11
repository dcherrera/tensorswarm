/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 David (Corey) Herrera */
/**
 * @file tswarm_daemon_client.h
 * @brief The CLI's side of tswarmd (spec §14.1): `tswarm daemon url | status | ls | add | accept | pause | resume |
 *        remove`, and `tswarm get <link>` without `-o`, which hands the download to the running daemon and follows it
 *        (licence printed before the download starts). The daemon is found by `tswarmd.port` and `token` in the state
 *        dir (`--state-dir`, default ~/.tensorswarm).
 *
 * @status None
 * @issues None
 * @todo None
 */

#ifndef TSWARM_DAEMON_CLIENT_H
#define TSWARM_DAEMON_CLIENT_H

/** `tswarm daemon ...`. @return the exit status. */
int tswarm_daemon_command(int argc, char **argv);

/** `tswarm get <link> [--state-dir D]` with no `-o`: through tswarmd. @return the exit status. */
int tswarm_daemon_get_command(int argc, char **argv);

#endif
