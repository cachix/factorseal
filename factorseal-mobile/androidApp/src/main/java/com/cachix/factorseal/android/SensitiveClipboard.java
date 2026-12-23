package com.cachix.factorseal.android;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;
import java.util.UUID;

final class SensitiveClipboard {
    private static final String OWNER = "com.cachix.factorseal.clip";
    private static final long TTL = 30_000L;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static String pending;
    private static long deadline;
    private static long copied;

    private SensitiveClipboard() {}

    static synchronized boolean copy(Context context, String text) {
        String token = UUID.randomUUID().toString();
        ClipData clip = ClipData.newPlainText(context.getPackageName(), text);
        PersistableBundle extras = new PersistableBundle();
        extras.putBoolean(Build.VERSION.SDK_INT >= 33
                ? ClipDescription.EXTRA_IS_SENSITIVE : "android.content.extra.IS_SENSITIVE", true);
        extras.putString(OWNER, token);
        clip.getDescription().setExtras(extras);
        try {
            context.getSystemService(ClipboardManager.class).setPrimaryClip(clip);
        } catch (RuntimeException unavailable) {
            return false;
        }
        pending = token;
        copied = SystemClock.elapsedRealtime();
        deadline = copied + TTL;
        MAIN.postDelayed(() -> expire(context), TTL);
        return true;
    }

    static synchronized void clearOnSeal(Context context) {
        deadline = 0;
        expire(context);
    }

    // Android hides the clipboard from background apps but still lets them clear it.
    // Near the deadline the copy is almost certainly ours. Any later, wait for focus
    // and check the ownership token, so a newer copy is never lost.
    static synchronized void expire(Context context) {
        if (pending == null || SystemClock.elapsedRealtime() < deadline) return;
        try {
            ClipboardManager clipboard = context.getSystemService(ClipboardManager.class);
            ClipDescription description = clipboard.getPrimaryClipDescription();
            if (description == null) {
                if (SystemClock.elapsedRealtime() - copied < 2 * TTL) clipboard.clearPrimaryClip();
                return;
            }
            PersistableBundle extras = description.getExtras();
            if (extras != null && pending.equals(extras.getString(OWNER))) {
                clipboard.clearPrimaryClip();
            }
            pending = null;
        } catch (SecurityException ignored) {
            // The foreground window may still be changing.
        }
    }
}
