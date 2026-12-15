package com.cachix.factorseal.android;

import android.app.Application;
import android.content.Context;
import com.cachix.factorseal.core.NativeCore;
import java.io.File;

public final class FactorSealApplication extends Application {
    @Override public void onCreate() {
        super.onCreate();
        System.loadLibrary("factorseal_mobile");
        NativeCore.initialize(this);
    }

    public static String vaultDirectory(Context context) {
        return new File(context.getNoBackupFilesDir(), "factorseal").getAbsolutePath();
    }
}
