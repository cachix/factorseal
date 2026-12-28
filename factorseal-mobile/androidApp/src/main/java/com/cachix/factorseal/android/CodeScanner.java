package com.cachix.factorseal.android;

import android.Manifest;
import android.app.Activity;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.graphics.Matrix;
import android.graphics.SurfaceTexture;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.OutputConfiguration;
import android.hardware.camera2.params.SessionConfiguration;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Size;
import android.view.Gravity;
import android.view.Surface;
import android.view.TextureView;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.Toast;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

final class CodeScanner {
    private static final int CAMERA = 423;
    private final Activity activity;
    private boolean requesting;
    private volatile Preview current;

    CodeScanner(Activity activity) { this.activity = activity; }

    private native boolean frame(ByteBuffer pixels, int width, int height, int stride);
    private native void cancelled();

    void start() {
        if (current != null || requesting || activity.isFinishing() || activity.isDestroyed()) return;
        if (activity.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requesting = true;
            activity.requestPermissions(new String[] { Manifest.permission.CAMERA }, CAMERA);
            return;
        }
        current = new Preview();
        // Screen readers see only GPUI inside the content view, so put the scanner beside it.
        ((ViewGroup) activity.getWindow().getDecorView()).addView(current.layer, new ViewGroup.LayoutParams(-1, -1));
        coverPage(true);
    }

    private void coverPage(boolean covered) {
        activity.findViewById(android.R.id.content).setImportantForAccessibility(covered
                ? View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS : View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
    }

    void permission(int request, int[] results) {
        if (request != CAMERA || !requesting) return;
        requesting = false;
        if (results.length > 0 && results[0] == PackageManager.PERMISSION_GRANTED) {
            start();
        } else {
            cancelled();
            Toast.makeText(activity, "Allow camera access to scan codes", Toast.LENGTH_SHORT).show();
        }
    }

    boolean close() {
        if (requesting) requesting = false;
        else if (current != null) current.stop();
        else return false;
        cancelled();
        return true;
    }

    // Each session owns its callbacks. A late camera open cannot replace a newer scan.
    private final class Preview implements TextureView.SurfaceTextureListener {
        final FrameLayout layer = new FrameLayout(activity);
        final TextureView view = new TextureView(activity);
        final HandlerThread thread = new HandlerThread("QR scanner");
        Handler worker;
        CameraDevice camera;
        Surface preview;
        ImageReader reader;
        Size size;
        int orientation;
        boolean found;

        Preview() {
            layer.setBackgroundColor(Color.BLACK);
            layer.setClickable(true);
            layer.setAccessibilityPaneTitle("Scan a code");
            view.setSurfaceTextureListener(this);
            layer.addView(view);
            Button cancel = new Button(activity);
            cancel.setText(android.R.string.cancel);
            cancel.setOnClickListener(button -> close());
            FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(-2, -2, Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
            params.bottomMargin = Math.round(56 * activity.getResources().getDisplayMetrics().density);
            layer.addView(cancel, params);
        }

        @Override public void onSurfaceTextureAvailable(SurfaceTexture texture, int width, int height) {
            if (current != this) return;
            CameraManager manager = activity.getSystemService(CameraManager.class);
            try {
                for (String id : manager.getCameraIdList()) {
                    CameraCharacteristics info = manager.getCameraCharacteristics(id);
                    if (!Integer.valueOf(CameraCharacteristics.LENS_FACING_BACK)
                            .equals(info.get(CameraCharacteristics.LENS_FACING))) continue;
                    StreamConfigurationMap map = info.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                    if (map == null) continue;
                    List<Size> previews = Arrays.asList(map.getOutputSizes(SurfaceTexture.class));
                    size = Arrays.stream(map.getOutputSizes(ImageFormat.YUV_420_888))
                            .filter(previews::contains)
                            .filter(s -> s.getWidth() <= 1280 && s.getHeight() <= 960)
                            .min(Comparator.comparingInt(s -> Math.abs(s.getWidth() * s.getHeight() - 1280 * 720)))
                            .orElse(null);
                    if (size == null) continue;
                    orientation = info.get(CameraCharacteristics.SENSOR_ORIENTATION);
                    texture.setDefaultBufferSize(size.getWidth(), size.getHeight());
                    preview = new Surface(texture);
                    transform(width, height);
                    thread.start();
                    worker = new Handler(thread.getLooper());
                    reader = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.YUV_420_888, 3);
                    reader.setOnImageAvailableListener(this::analyze, worker);
                    if (activity.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) break;
                    manager.openCamera(id, activity.getMainExecutor(), device);
                    return;
                }
            } catch (CameraAccessException | RuntimeException unavailable) {
                // The camera may have been disconnected or disabled by device policy.
            }
            failed();
        }

        private final CameraDevice.StateCallback device = new CameraDevice.StateCallback() {
            @Override public void onOpened(CameraDevice opened) {
                if (current != Preview.this) {
                    opened.close();
                    return;
                }
                camera = opened;
                try {
                    List<OutputConfiguration> outputs = Arrays.asList(new OutputConfiguration(preview),
                            new OutputConfiguration(reader.getSurface()));
                    camera.createCaptureSession(new SessionConfiguration(SessionConfiguration.SESSION_REGULAR,
                            outputs, activity.getMainExecutor(), session));
                } catch (CameraAccessException | RuntimeException unavailable) {
                    failed();
                }
            }
            @Override public void onDisconnected(CameraDevice disconnected) { disconnected.close(); failed(); }
            @Override public void onError(CameraDevice broken, int error) { broken.close(); failed(); }
        };

        private final CameraCaptureSession.StateCallback session = new CameraCaptureSession.StateCallback() {
            @Override public void onConfigured(CameraCaptureSession capture) {
                if (current != Preview.this) {
                    capture.close();
                    return;
                }
                try {
                    CaptureRequest.Builder request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
                    request.addTarget(preview);
                    request.addTarget(reader.getSurface());
                    capture.setRepeatingRequest(request.build(), null, null);
                } catch (CameraAccessException | RuntimeException unavailable) {
                    failed();
                }
            }
            @Override public void onConfigureFailed(CameraCaptureSession capture) { failed(); }
        };

        private void analyze(ImageReader source) {
            if (current != this || found) return;
            try (Image image = source.acquireLatestImage()) {
                if (image == null) return;
                Image.Plane y = image.getPlanes()[0];
                found = frame(y.getBuffer(), image.getWidth(), image.getHeight(), y.getRowStride());
                if (found) activity.runOnUiThread(this::stop);
            } catch (IllegalStateException unavailable) {
                activity.runOnUiThread(this::failed);
            }
        }

        private void failed() {
            if (current != this) return;
            close();
            Toast.makeText(activity, "Camera unavailable", Toast.LENGTH_SHORT).show();
        }

        void stop() {
            if (current != this) return;
            current = null;
            if (camera != null) camera.close();
            if (preview != null) preview.release();
            // The direct luminance buffer must stay valid until the JNI call returns.
            if (reader != null) {
                reader.setOnImageAvailableListener(null, null);
                worker.post(reader::close);
            }
            thread.quitSafely();
            if (layer.getParent() instanceof ViewGroup parent) parent.removeView(layer);
            coverPage(false);
        }

        private void transform(int width, int height) {
            int rotation = view.getDisplay().getRotation() * 90;
            boolean swap = (orientation - rotation) % 180 != 0;
            float w = swap ? size.getHeight() : size.getWidth();
            float h = swap ? size.getWidth() : size.getHeight();
            float scale = Math.max(width / w, height / h);
            Matrix matrix = new Matrix();
            matrix.setRotate(-rotation, width / 2f, height / 2f);
            matrix.postScale(scale * w / (rotation % 180 == 0 ? width : height),
                    scale * h / (rotation % 180 == 0 ? height : width), width / 2f, height / 2f);
            view.setTransform(matrix);
        }

        @Override public void onSurfaceTextureSizeChanged(SurfaceTexture texture, int w, int h) {
            if (current == this && size != null) transform(w, h);
        }

        @Override public boolean onSurfaceTextureDestroyed(SurfaceTexture texture) {
            if (current == this) close();
            return true;
        }

        @Override public void onSurfaceTextureUpdated(SurfaceTexture texture) {}
    }
}
