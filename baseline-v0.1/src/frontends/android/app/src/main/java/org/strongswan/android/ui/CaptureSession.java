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

import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import org.strongswan.android.logic.PocketSession;

/** Process-scoped capture controller, independent of the Tools Activity lifecycle. */
final class CaptureSession {
    static volatile long until;
    private static long generation;
    private static final Handler handler = new Handler(Looper.getMainLooper());
    private static final Runnable watchdog = new Runnable() {
        @Override public void run() { sample(0); }
    };

    static synchronized long[] sample(int action) {
        handler.removeCallbacks(watchdog);
        long[] result;
        if (action == 1) {
            if (!"Connected".equals(PocketSession.state)) return Diagnostics.sample(2);
            result = Diagnostics.sample(1);
            until = SystemClock.elapsedRealtime() + 60_000;
            generation = result[4];
        } else {
            result = Diagnostics.sample(action);
        }
        if (result[3] != 0) {
            if (!"Connected".equals(PocketSession.state) ||
                result[4] != generation || SystemClock.elapsedRealtime() >= until) {
                result = Diagnostics.sample(2);
            } else {
                handler.postDelayed(watchdog, Math.min(500, Math.max(1, until - SystemClock.elapsedRealtime())));
            }
        }
        return result;
    }
}
