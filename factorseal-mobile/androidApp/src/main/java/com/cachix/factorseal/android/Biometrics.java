package com.cachix.factorseal.android;

import android.app.Activity;
import android.content.Context;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.os.Looper;
import java.lang.ref.WeakReference;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import javax.crypto.Cipher;

import static android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG;

final class Biometrics {
    // Result codes are shared with core/src/android.rs.
    private static final int AUTHORIZED = 0, CANCELLED = 1, DENIED = 2, UNAVAILABLE = 3;
    private static volatile WeakReference<Activity> foreground = new WeakReference<>(null);
    private static CancellationSignal active;

    private Biometrics() {}

    static void attach(Activity activity) {
        if (foreground.get() != activity) {
            if (active != null) active.cancel();
            active = null;
            foreground = new WeakReference<>(activity);
        }
    }

    static void detach(Activity activity) {
        if (foreground.get() == activity) attach(null);
    }

    static boolean available(Context context) {
        if (Build.VERSION.SDK_INT < 30) return false;
        BiometricManager manager = context.getSystemService(BiometricManager.class);
        return manager != null && manager.canAuthenticate(BIOMETRIC_STRONG)
                == BiometricManager.BIOMETRIC_SUCCESS;
    }

    // The Rust key protector calls from a worker thread. Only the prompt runs on the UI thread.
    public static int authorize(Cipher cipher) {
        Activity activity = foreground.get();
        if (activity == null || Looper.myLooper() == Looper.getMainLooper()
                || Build.VERSION.SDK_INT < 30) return UNAVAILABLE;
        ArrayBlockingQueue<Integer> outcome = new ArrayBlockingQueue<>(1);
        CancellationSignal signal = new CancellationSignal();
        activity.runOnUiThread(() -> {
            if (foreground.get() != activity || activity.isFinishing() || activity.isDestroyed()
                    || active != null || signal.isCanceled()) {
                outcome.offer(UNAVAILABLE);
                return;
            }
            active = signal;
            try {
                new BiometricPrompt.Builder(activity)
                        .setTitle(activity.getApplicationInfo().loadLabel(activity.getPackageManager()))
                        .setNegativeButton(activity.getString(android.R.string.cancel), activity.getMainExecutor(),
                                (dialog, which) -> outcome.offer(CANCELLED))
                        .setAllowedAuthenticators(BIOMETRIC_STRONG)
                        .build()
                        .authenticate(new BiometricPrompt.CryptoObject(cipher), signal, activity.getMainExecutor(),
                                new BiometricPrompt.AuthenticationCallback() {
                                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                                        outcome.offer(signal.isCanceled() ? CANCELLED : AUTHORIZED);
                                    }

                                    @Override public void onAuthenticationError(int code, CharSequence message) {
                                        outcome.offer(errorCode(code));
                                    }
                                });
            } catch (RuntimeException unavailable) {
                outcome.offer(UNAVAILABLE);
            }
        });
        try {
            Integer result = outcome.poll(2, TimeUnit.MINUTES);
            return result == null || foreground.get() != activity ? CANCELLED : result;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return CANCELLED;
        } finally {
            activity.runOnUiThread(() -> {
                if (active == signal) active = null;
                signal.cancel();
            });
        }
    }

    private static int errorCode(int code) {
        switch (code) {
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT:
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT:
                return DENIED;
            case BiometricPrompt.BIOMETRIC_ERROR_CANCELED:
            case BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED:
            case BiometricPrompt.BIOMETRIC_ERROR_TIMEOUT:
                return CANCELLED;
            default:
                return UNAVAILABLE;
        }
    }
}
