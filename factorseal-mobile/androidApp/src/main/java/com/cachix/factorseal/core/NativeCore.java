package com.cachix.factorseal.core;

import android.content.Context;

public final class NativeCore {
    private NativeCore() {}

    public static native void initialize(Context context);
}
