package com.cachix.factorseal.android;

import android.app.Activity;
import android.content.ContentResolver;
import android.content.Intent;
import android.net.Uri;
import android.widget.Toast;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

final class DocumentPicker {
    private static final int OPEN = 421, SAVE = 422;
    private static final int LIMIT = 256 * 1024 * 1024;
    private volatile Activity activity;
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private byte[] output;
    private volatile int generation;
    boolean pending;

    void attach(Activity activity) { this.activity = activity; }

    private native void picked(byte[] bytes);
    private native void saved();

    void open() {
        launch(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*"), null);
    }

    void save(String name, byte[] bytes) {
        launch(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/octet-stream")
                .putExtra(Intent.EXTRA_TITLE, name), bytes);
    }

    private void launch(Intent intent, byte[] bytes) {
        if (pending || activity.isFinishing() || activity.isDestroyed()) {
            if (bytes != null) Arrays.fill(bytes, (byte) 0);
            return;
        }
        generation++;
        pending = true;
        output = bytes;
        try {
            activity.startActivityForResult(intent.addCategory(Intent.CATEGORY_OPENABLE), bytes == null ? OPEN : SAVE);
        } catch (RuntimeException unavailable) {
            cancel();
            if (bytes == null) picked(new byte[0]);
            else saveFailed();
        }
    }

    void result(int request, int result, Intent intent) {
        if (!pending || request != (output == null ? OPEN : SAVE)) return;
        pending = false;
        byte[] bytes = output;
        output = null;
        Uri uri = result == Activity.RESULT_OK && intent != null ? intent.getData() : null;
        if (uri == null || !ContentResolver.SCHEME_CONTENT.equals(uri.getScheme())) {
            // Cancel releases the pending import key without reporting a failed read.
            if (bytes == null) picked(result == Activity.RESULT_CANCELED ? null : new byte[0]);
            else Arrays.fill(bytes, (byte) 0);
            return;
        }
        int token = generation;
        io.execute(() -> {
            if (bytes != null) write(uri, bytes, token);
            else read(uri, token);
        });
    }

    private void write(Uri uri, byte[] bytes, int token) {
        if (generation != token) {
            Arrays.fill(bytes, (byte) 0);
            return;
        }
        try (OutputStream stream = activity.getContentResolver().openOutputStream(uri, "wt")) {
            if (stream == null) throw new IOException();
            if (generation == token) stream.write(bytes);
        } catch (IOException | RuntimeException failure) {
            activity.runOnUiThread(this::saveFailed);
            return;
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
        // Providers can report a full disk only when the stream closes.
        if (generation == token) saved();
    }

    private void saveFailed() {
        if (!activity.isDestroyed()) Toast.makeText(activity, "Could not save file", Toast.LENGTH_SHORT).show();
    }

    private void read(Uri uri, int token) {
        byte[] bytes = null;
        try (InputStream stream = activity.getContentResolver().openInputStream(uri)) {
            if (stream == null) throw new IOException();
            bytes = readBounded(stream);
            if (generation == token) picked(bytes);
        } catch (IOException | RuntimeException | OutOfMemoryError failure) {
            if (bytes == null && generation == token) picked(new byte[0]);
        } finally {
            if (bytes != null) Arrays.fill(bytes, (byte) 0);
        }
    }

    // Providers can stream data without a known size. Bound actual bytes and clear old buffers.
    static byte[] readBounded(InputStream stream) throws IOException {
        byte[] data = new byte[8192];
        int size = 0;
        try {
            while (true) {
                if (size == data.length) {
                    int next = stream.read();
                    if (next < 0) break;
                    if (size == LIMIT) throw new IOException();
                    byte[] larger = Arrays.copyOf(data, size * 2);
                    Arrays.fill(data, (byte) 0);
                    data = larger;
                    data[size++] = (byte) next;
                }
                int count = stream.read(data, size, data.length - size);
                if (count < 0) break;
                if (count == 0) throw new IOException();
                size += count;
            }
            if (size != data.length) return Arrays.copyOf(data, size);
            byte[] full = data;
            data = null;
            return full;
        } finally {
            if (data != null) Arrays.fill(data, (byte) 0);
        }
    }

    void cancel() {
        generation++;
        if (output != null) Arrays.fill(output, (byte) 0);
        output = null;
        pending = false;
    }

    void destroy() {
        cancel();
        io.shutdown();
    }
}
