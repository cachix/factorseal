package com.cachix.factorseal.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.UiModeManager;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.res.Configuration;
import android.graphics.Insets;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.provider.Settings;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowInsetsAnimation;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.window.BackEvent;
import android.window.OnBackAnimationCallback;
import android.window.OnBackInvokedDispatcher;
import android.window.OnBackInvokedCallback;
import com.cachix.factorseal.R;
import java.util.Arrays;
import java.util.List;

/** Android owns the secure surface and device services. GPUI owns the window and render thread. */
public class GpuiActivity extends Activity implements SurfaceHolder.Callback {
    private static final String WINDOW = "gpui-window";
    private static final String DEADLINE = "autofill-deadline";
    private static final long AUTOFILL_TIMEOUT = 120_000L;

    private DocumentPicker files;
    private CodeScanner scanner;
    private GpuiSurface surface;
    private View shield;
    private long windowId;
    private long deadline;
    // Rust asks for these while it draws, so read the system services only on resume.
    private volatile boolean biometricAvailable;
    private volatile boolean autofillEnabled;
    private volatile boolean autofillOffered;
    // The page colour and theme the app last drew. They outlive a recreated activity.
    private static Integer page;
    private static boolean pageDark;
    private boolean darkBars;
    private boolean enteringForeground = true;
    // GPUI is drawing a predictive back gesture that still needs its cancel or commit.
    private boolean backGesture;
    private OnBackInvokedCallback backCallback;
    private boolean backRegistered;
    private final Runnable timeout = this::coverAndLock;
    private final Runnable reveal = this::revealLockedFrame;
    private final BroadcastReceiver screenOff = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            files.cancel();
            coverAndLock();
        }
    };

    private native void attach(long id, String directory, String cache, boolean autofill, String request);
    private native void showSurface(long id, Surface surface, float density);
    private native void removeSurface(long id);
    private native void active(long id, boolean active);
    private native void closeWindow(long id);
    private native void foreground();
    private native void lock();
    private native void background();
    private native boolean lockedFrameReady();
    private native boolean navigateBack();
    private native boolean hasBackTarget();
    private native boolean backStarted();
    private native void backProgressed(float progress);
    private native void backCancelled();
    private native boolean backCommitted();
    private native void imeInset(float bottom);
    private native void systemColors(int[] colors, float contrast);

    protected boolean isAutofill() { return false; }
    protected String autofillRequest() { return null; }
    public void finishAutofill(String username, String password) {}

    @SuppressWarnings("deprecation") // Opt in to edge-to-edge before Android 15.
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        String request = autofillRequest();
        long now = SystemClock.elapsedRealtime();
        deadline = state == null ? now + AUTOFILL_TIMEOUT : state.getLong(DEADLINE, now + AUTOFILL_TIMEOUT);
        if (isAutofill() && (request == null || now >= deadline)) {
            finish();
            return;
        }
        windowId = state == null ? SystemClock.elapsedRealtimeNanos() : state.getLong(WINDOW, SystemClock.elapsedRealtimeNanos());
        // Rotating inside the system picker must not lose the file being chosen.
        files = getLastNonConfigurationInstance() instanceof DocumentPicker kept ? kept : new DocumentPicker();
        files.attach(this);
        scanner = new CodeScanner(this);
        surface = new GpuiSurface(this);
        shield = new View(this);
        boolean dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK)
                == Configuration.UI_MODE_NIGHT_YES;
        paint(page == null ? getColor(dark ? R.color.ink : R.color.paper) : page, page == null ? dark : pageDark);
        shield.setClickable(true);
        shield.setVisibility(View.GONE);
        FrameLayout frame = new FrameLayout(this);
        frame.addView(surface);
        frame.addView(shield);
        if (Build.VERSION.SDK_INT >= 30) {
            if (Build.VERSION.SDK_INT < 35) getWindow().setDecorFitsSystemWindows(false);
            // Keep the secure GPU surface at its full size. Only GPUI content
            // moves with the keyboard, including interactive dismissal.
            getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING);
            @android.annotation.SuppressLint("UseRequiresApi") // The local callback cannot escape this SDK guard. No AndroidX dependency.
            @android.annotation.TargetApi(30) // Only instantiated in the API 30 branch above.
            class Keyboard extends WindowInsetsAnimation.Callback implements View.OnApplyWindowInsetsListener {
                private final int ime = WindowInsets.Type.ime();
                private final int system = WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout();
                private WindowInsets target;
                private int running;
                private int last = -1;

                Keyboard() { super(DISPATCH_MODE_CONTINUE_ON_SUBTREE); }

                private void update(WindowInsets insets) {
                    int bottom = Math.max(0, insets.getInsets(ime).bottom - insets.getInsets(system).bottom);
                    if (last != bottom) {
                        last = bottom;
                        imeInset(bottom / getResources().getDisplayMetrics().density);
                    }
                }

                @Override public WindowInsets onApplyWindowInsets(View view, WindowInsets insets) {
                    // The controller exists only once the window is attached.
                    colorBars();
                    Insets bounds = insets.getInsets(system);
                    // GPUI gives screen readers positions inside its surface and attaches
                    // to the content view, so inset that view and keep the two aligned.
                    View content = findViewById(android.R.id.content);
                    ViewGroup.MarginLayoutParams edges = (ViewGroup.MarginLayoutParams) content.getLayoutParams();
                    edges.setMargins(bounds.left, bounds.top, bounds.right, bounds.bottom);
                    content.setLayoutParams(edges);
                    surface.keyboardVisible(insets.isVisible(ime));
                    target = insets;
                    if (running == 0) update(insets);
                    return insets;
                }

                @Override public void onPrepare(WindowInsetsAnimation animation) {
                    if ((animation.getTypeMask() & ime) != 0) running++;
                }

                @Override public WindowInsets onProgress(WindowInsets insets, List<WindowInsetsAnimation> animations) {
                    if (running > 0) update(insets);
                    return insets;
                }

                @Override public void onEnd(WindowInsetsAnimation animation) {
                    if ((animation.getTypeMask() & ime) != 0 && --running == 0 && target != null) update(target);
                }
            }
            Keyboard keyboard = new Keyboard();
            frame.setOnApplyWindowInsetsListener(keyboard);
            frame.setWindowInsetsAnimationCallback(keyboard);
        }
        if (Build.VERSION.SDK_INT >= 33) {
            setRecentsScreenshotEnabled(false);
            if (Build.VERSION.SDK_INT >= 34) {
                backCallback = new OnBackAnimationCallback() {
                    @Override public void onBackStarted(BackEvent event) {
                        endBackGesture();
                        backGesture = surface != null && !isFinishing() && backStarted();
                    }

                    @Override public void onBackProgressed(BackEvent event) {
                        if (backGesture) backProgressed(event.getProgress());
                    }

                    @Override public void onBackCancelled() { endBackGesture(); }

                    @Override public void onBackInvoked() {
                        boolean owned = backGesture;
                        backGesture = false;
                        if (!owned) goBack();
                        else if (scanner.close()) backCancelled();
                        else if (!backCommitted()) goBack();
                    }
                };
            } else {
                backCallback = this::goBack;
            }
        }
        sendSystemColors();
        // Android empties this folder when the app or the system is updated.
        attach(windowId, FactorSealApplication.vaultDirectory(this), getCodeCacheDir().getPath(), isAutofill(), request);
        surface.getHolder().addCallback(this);
        setContentView(frame);
        IntentFilter filter = new IntentFilter(Intent.ACTION_SCREEN_OFF);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(screenOff, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(screenOff, filter);
        }
        if (isAutofill()) shield.postDelayed(timeout, deadline - SystemClock.elapsedRealtime());
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putLong(WINDOW, windowId);
        state.putLong(DEADLINE, deadline);
        super.onSaveInstanceState(state);
    }

    @Override public Object onRetainNonConfigurationInstance() { return files; }

    @Override public void surfaceCreated(SurfaceHolder holder) {
        showSurface(windowId, holder.getSurface(), getResources().getDisplayMetrics().density);
    }

    @Override public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        surfaceCreated(holder);
    }

    @Override public void surfaceDestroyed(SurfaceHolder holder) {
        removeSurface(windowId);
    }

    @Override protected void onResume() {
        super.onResume();
        if (surface == null) return;
        if (isAutofill() && SystemClock.elapsedRealtime() >= deadline) {
            coverAndLock();
            return;
        }
        Biometrics.attach(this);
        biometricAvailable = Biometrics.available(this);
        android.view.autofill.AutofillManager manager =
                getSystemService(android.view.autofill.AutofillManager.class);
        autofillEnabled = manager != null && manager.hasEnabledAutofillServices();
        autofillOffered = manager != null && manager.isAutofillSupported() && !autofillEnabled;
        sendSystemColors();
        active(windowId, true);
        syncBackTarget();
    }

    @Override protected void onPause() {
        endBackGesture();
        if (surface != null) active(windowId, false);
        super.onPause();
    }

    @Override protected void onStop() {
        if (surface != null && !isChangingConfigurations() && (!files.pending || isAutofill())) {
            // A copied password still has to reach the app it was copied for.
            cover(false);
        }
        super.onStop();
    }

    @Override protected void onDestroy() {
        if (Build.VERSION.SDK_INT >= 33 && backRegistered) {
            getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback(backCallback);
            backRegistered = false;
        }
        if (surface != null) {
            shield.removeCallbacks(timeout);
            shield.removeCallbacks(reveal);
            unregisterReceiver(screenOff);
            Biometrics.detach(this);
            scanner.close();
            if (!isChangingConfigurations()) {
                files.destroy();
                closeWindow(windowId);
            }
        }
        super.onDestroy();
    }

    @Override public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        if (!focus || surface == null || isFinishing()) return;
        if (enteringForeground) {
            enteringForeground = false;
            foreground();
        }
        revealLockedFrame();
        SensitiveClipboard.expire(getApplicationContext());
    }

    // Wallpaper and contrast can change while FactorSeal is in the background.
    /** Rust calls this from its own thread when the page colour changes. */
    public void pageColor(int color, boolean dark) {
        runOnUiThread(() -> {
            page = color;
            pageDark = dark;
            paint(color, dark);
        });
    }

    // GPUI does not draw behind the system bars, so the window continues the page there.
    private void paint(int color, boolean dark) {
        darkBars = dark;
        shield.setBackgroundColor(color);
        if (Build.VERSION.SDK_INT < 30) return;
        getWindow().setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(color));
        colorBars();
    }

    private void colorBars() {
        if (Build.VERSION.SDK_INT < 30) return;
        WindowInsetsController controller = getWindow().getDecorView().getWindowInsetsController();
        int light = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
        if (controller != null) controller.setSystemBarsAppearance(darkBars ? 0 : light, light);
    }

    private void sendSystemColors() {
        if (Build.VERSION.SDK_INT < 31) {
            systemColors(null, 0f);
            return;
        }
        int[] shades = {
            android.R.color.system_accent1_10, android.R.color.system_accent1_50,
            android.R.color.system_accent1_100, android.R.color.system_accent1_200,
            android.R.color.system_accent1_300, android.R.color.system_accent1_400,
            android.R.color.system_accent1_500, android.R.color.system_accent1_600,
            android.R.color.system_accent1_700, android.R.color.system_accent1_800,
            android.R.color.system_accent1_900, android.R.color.system_accent1_1000,
            android.R.color.system_neutral1_10, android.R.color.system_neutral1_50,
            android.R.color.system_neutral1_100, android.R.color.system_neutral1_200,
            android.R.color.system_neutral1_300, android.R.color.system_neutral1_400,
            android.R.color.system_neutral1_500, android.R.color.system_neutral1_600,
            android.R.color.system_neutral1_700, android.R.color.system_neutral1_800,
            android.R.color.system_neutral1_900, android.R.color.system_neutral1_1000,
            android.R.color.system_neutral2_10, android.R.color.system_neutral2_50,
            android.R.color.system_neutral2_100, android.R.color.system_neutral2_200,
            android.R.color.system_neutral2_300, android.R.color.system_neutral2_400,
            android.R.color.system_neutral2_500, android.R.color.system_neutral2_600,
            android.R.color.system_neutral2_700, android.R.color.system_neutral2_800,
            android.R.color.system_neutral2_900, android.R.color.system_neutral2_1000,
        };
        int[] colors = new int[shades.length];
        for (int i = 0; i < shades.length; i++) colors[i] = getColor(shades[i]);
        float contrast = 0f;
        if (Build.VERSION.SDK_INT >= 34) {
            UiModeManager mode = getSystemService(UiModeManager.class);
            if (mode != null) contrast = mode.getContrast();
        }
        systemColors(colors, contrast);
    }

    private void coverAndLock() { cover(true); }

    private void cover(boolean clearCopy) {
        scanner.close();
        Biometrics.detach(this);
        if (shield.getVisibility() != View.VISIBLE) {
            shield.setVisibility(View.VISIBLE);
            if (clearCopy) lock();
            else background();
        } else if (clearCopy) {
            clearCopiedSecret();
        }
        enteringForeground = true;
        if (isAutofill()) {
            if (!isFinishing()) finish();
        } else {
            shield.removeCallbacks(reveal);
            shield.postOnAnimation(reveal);
        }
    }

    private void revealLockedFrame() {
        if (!hasWindowFocus() || shield.getVisibility() != View.VISIBLE || isFinishing()) return;
        if (lockedFrameReady()) {
            shield.setVisibility(View.GONE);
        } else {
            shield.removeCallbacks(reveal);
            shield.postOnAnimation(reveal);
        }
    }

    @SuppressWarnings("deprecation")
    @android.annotation.SuppressLint("GestureBackNavigation") // Legacy fallback only. API 33+ registers an OnBackInvokedCallback.
    @Override public void onBackPressed() { goBack(); }

    private void goBack() {
        if (surface == null || scanner.close() || navigateBack()) return;
        if (isAutofill()) coverAndLock();
        else finish();
    }

    // At the vault root let Android animate back to the launcher. Nested pages
    // take over only while a destination (or an autofill request) is present.
    public void syncBackTarget() {
        if (Build.VERSION.SDK_INT < 33) return;
        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed() || backCallback == null) return;
            boolean needed = isAutofill() || hasBackTarget();
            if (needed == backRegistered) return;
            OnBackInvokedDispatcher back = getOnBackInvokedDispatcher();
            if (needed) {
                back.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, backCallback);
            } else {
                endBackGesture();
                back.unregisterOnBackInvokedCallback(backCallback);
            }
            backRegistered = needed;
        });
    }

    private void endBackGesture() {
        if (!backGesture) return;
        backGesture = false;
        backCancelled();
    }

    @Override protected void onActivityResult(int request, int result, Intent intent) {
        super.onActivityResult(request, result, intent);
        if (files != null) files.result(request, result, intent);
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (scanner != null) scanner.permission(request, results);
    }

    // Methods called from the GPUI render thread.
    public void gpuiFinishAutofill(String username, String password) {
        runOnUiThread(() -> {
            if (isAutofill() && !isDestroyed() && !isFinishing() && SystemClock.elapsedRealtime() < deadline) {
                finishAutofill(username, password);
            }
        });
    }

    public void graphicsUnavailable() {
        runOnUiThread(() -> {
            if (!isFinishing() && !isDestroyed()) {
                new AlertDialog.Builder(this)
                        .setMessage("FactorSeal could not start graphics on this device.")
                        .setPositiveButton(android.R.string.ok, null)
                        .setOnDismissListener(dialog -> finish())
                        .show();
            }
        });
    }

    public void gpuiEditorHint(int hint) {
        runOnUiThread(() -> surface.editorHint(hint));
    }

    public void gpuiShowKeyboard(int kind, long session) {
        runOnUiThread(() -> surface.showKeyboard(kind, session));
    }

    public void gpuiHideKeyboard(long session) {
        runOnUiThread(() -> surface.hideKeyboard(session));
    }

    public void gpuiResetComposition(long session) {
        runOnUiThread(() -> surface.resetComposition(session));
    }

    public void gpuiUpdateInputSnapshot(long session, String text, int start, int end,
            int markedStart, int markedEnd, long generation) {
        runOnUiThread(() -> surface.selection(session, start, end, markedStart, markedEnd));
    }

    public boolean openWebsite(String address) {
        Uri uri = Uri.parse(address);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null) {
            return false;
        }
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE));
            return true;
        } catch (ActivityNotFoundException | SecurityException ignored) {
            return false;
        }
    }

    // A vault that seals itself must not finish an export the user has not placed yet.
    public void cancelRequests() {
        runOnUiThread(() -> {
            if (files != null && files.pending) files.cancel();
            if (scanner != null) scanner.close();
        });
    }

    public void clearCopiedSecret() { SensitiveClipboard.clearOnSeal(getApplicationContext()); }
    public boolean copySecret(String text, long seconds) {
        if (!SensitiveClipboard.copy(getApplicationContext(), text, seconds * 1000)) return false;
        runOnUiThread(() -> {
            if (surface != null && surface.hasWindowFocus()) {
                surface.performHapticFeedback(android.view.HapticFeedbackConstants.VIRTUAL_KEY);
            }
        });
        return true;
    }
    public void holdFeedback() {
        runOnUiThread(() -> {
            if (surface != null) surface.performHapticFeedback(android.view.HapticFeedbackConstants.LONG_PRESS);
        });
    }
    public String pasteText() { return SensitiveClipboard.paste(this); }
    public void forgetPaste() { SensitiveClipboard.forget(this); }

    public String deviceName() {
        String name = Settings.Global.getString(getContentResolver(), Settings.Global.DEVICE_NAME);
        return name == null || name.isBlank() ? Build.MODEL : name;
    }

    public boolean biometricAvailable() { return biometricAvailable; }

    public boolean autofillEnabled() { return autofillEnabled; }

    public boolean autofillOffered() { return autofillOffered; }

    public void enableAutofill() {
        runOnUiThread(() -> {
            try {
                startActivity(new Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                        Uri.fromParts("package", getPackageName(), null)));
            } catch (ActivityNotFoundException | SecurityException ignored) {
                // Some device policies do not allow a new autofill provider.
            }
        });
    }

    public void scan() { runOnUiThread(() -> scanner.start()); }
    public void pickFile() { runOnUiThread(() -> files.open()); }
    public void saveFile(String name, byte[] bytes) {
        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) Arrays.fill(bytes, (byte) 0);
            else files.save(name, bytes);
        });
    }
}
