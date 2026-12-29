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

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.widget.Toast;
import java.io.IOException;
import java.io.OutputStream;

/** Saves the recorded packet headers to a file the user picks. */
final class CaptureExport {
    static final int REQUEST = 12602;

    private CaptureExport() {}

    static void start(Activity a) {
        try {
            Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            i.addCategory(Intent.CATEGORY_OPENABLE);
            i.setType("application/vnd.tcpdump.pcap");
            i.putExtra(Intent.EXTRA_TITLE, "IPsec_Pocket_capture.pcap");
            a.startActivityForResult(i, REQUEST);
        } catch (Exception e) {
            notice(a, "Unable to open the export file picker.");
        }
    }

    static boolean result(Activity a, int request, int result, Intent data) {
        if (request != REQUEST) return false;
        if (result != Activity.RESULT_OK || data == null || data.getData() == null) return true;
        Uri uri = data.getData();
        byte[] file = Diagnostics.pcap();
        new Thread(() -> {
            String message = "Capture saved.";
            try (OutputStream out = a.getContentResolver().openOutputStream(uri, "wt")) {
                if (out == null || file == null) throw new IOException("Nothing to write");
                out.write(file);
            } catch (Exception e) {
                message = "Export failed. Choose another location and retry.";
            }
            String text = message;
            a.runOnUiThread(() -> notice(a, text));
        }, "capture-export").start();
        return true;
    }

    private static void notice(Activity a, String text) {
        Toast.makeText(a, text, Toast.LENGTH_LONG).show();
    }
}
