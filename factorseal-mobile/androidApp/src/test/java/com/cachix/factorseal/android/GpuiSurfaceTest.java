package com.cachix.factorseal.android;

import static org.junit.Assert.assertEquals;

import android.text.InputType;
import android.view.inputmethod.EditorInfo;

import org.junit.Test;

public final class GpuiSurfaceTest {
    @Test public void editorActionsRetainThePrivacyFlags() {
        int flags = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING | EditorInfo.IME_FLAG_NO_EXTRACT_UI;
        assertEquals(flags | EditorInfo.IME_ACTION_DONE, GpuiSurface.editorOptions(GpuiSurface.DONE));
        assertEquals(flags | EditorInfo.IME_ACTION_NEXT, GpuiSurface.editorOptions(GpuiSurface.NEXT));
        assertEquals(flags | EditorInfo.IME_ACTION_NEXT, GpuiSurface.editorOptions(GpuiSurface.NUMERIC_NEXT));
        assertEquals(flags | EditorInfo.IME_ACTION_SEARCH, GpuiSurface.editorOptions(GpuiSurface.SEARCH));
        assertEquals(flags | EditorInfo.IME_ACTION_NONE | EditorInfo.IME_FLAG_NO_ENTER_ACTION,
                GpuiSurface.editorOptions(GpuiSurface.NEWLINE));
    }

    @Test public void numericAndMultilineInputsDoNotEnableSuggestions() {
        int text = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        assertEquals(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD,
                GpuiSurface.editorType(GpuiSurface.NUMERIC_NEXT, text));
        assertEquals(text | InputType.TYPE_TEXT_FLAG_MULTI_LINE, GpuiSurface.editorType(GpuiSurface.NEWLINE, text));
        assertEquals(text, GpuiSurface.editorType(GpuiSurface.NEXT, text));
    }
}
