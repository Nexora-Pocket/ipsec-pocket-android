/*
 * Copyright (C) 2026 Nexora Pocket
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

package org.strongswan.android.ui;

/** Native traffic counters and headers-only capture, see packet_capture.h. */
final class Diagnostics {
    static final int READ = 0, START = 1, STOP = 2, CLEAR = 3;
    /** Indexes into the array returned by sample(). */
    static final int RX = 0, TX = 1, COUNT = 2, ACTIVE = 3, GENERATION = 4;

    private Diagnostics() {}
    static native long[] sample(int action);
    static native byte[] pcap();
    /** Name of the VPN interface, e.g. tun0, empty if there is none. */
    static native String device();
}
