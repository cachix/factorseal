package com.cachix.factorseal.android;

import android.annotation.SuppressLint;
import android.content.Context;
import android.text.InputType;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.SurfaceView;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputMethodManager;

final class GpuiSurface extends SurfaceView {
    // gpui_mobile::android::host::ime_event command numbers.
    private static final int COMPOSE = 0, COMMIT = 1, DELETE = 2, DELETE_CODE_POINTS = 3;
    private static final int DISMISSED = 5, SELECT = 6;

    private final InputMethodManager keyboard;
    private final int[] points = new int[32 * 3];
    private long session;
    private int input;
    private boolean visible;

    GpuiSurface(Context context) {
        super(context);
        keyboard = context.getSystemService(InputMethodManager.class);
        setFocusableInTouchMode(true);
        setImportantForAutofill(IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        if (android.os.Build.VERSION.SDK_INT >= 30) setImportantForContentCapture(IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS);
        setSaveEnabled(false);
        setSecure(true);
    }

    private native boolean touch(int action, int index, int count, int[] points);
    private native void key(int code, int action, int modifiers);
    private native void ime(long session, int kind, String text, int start, int end);

    @SuppressLint("ClickableViewAccessibility")
    @Override public boolean onTouchEvent(MotionEvent event) {
        int count = event.getPointerCount();
        if (count * 3 > points.length) return false;
        for (int i = 0; i < count; i++) {
            points[i * 3] = event.getPointerId(i);
            points[i * 3 + 1] = Float.floatToRawIntBits(event.getX(i));
            points[i * 3 + 2] = Float.floatToRawIntBits(event.getY(i));
        }
        return touch(event.getActionMasked(), event.getActionIndex(), count, points);
    }

    @Override public boolean dispatchKeyEvent(KeyEvent event) {
        int action = event.getAction();
        if (event.isSystem() || (action != KeyEvent.ACTION_DOWN && action != KeyEvent.ACTION_UP)) {
            return super.dispatchKeyEvent(event);
        }
        key(event.getKeyCode(), action, event.getMetaState());
        return true;
    }

    void showKeyboard(int kind, long session) {
        switch (kind) {
            case 2:
                input = InputType.TYPE_CLASS_PHONE;
                break;
            case 3:
                input = InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD;
                break;
            case 5:
                input = InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL;
                break;
            default:
                input = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD
                        | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
        }
        requestFocus();
        resetComposition(session);
        keyboard.showSoftInput(this, 0);
    }

    void hideKeyboard(long session) {
        this.session = session;
        input = 0;
        keyboard.hideSoftInputFromWindow(getWindowToken(), 0);
    }

    void keyboardVisible(boolean shown) {
        if (visible && !shown && input != 0) ime(session, DISMISSED, "", 0, 0);
        visible = shown;
    }

    void resetComposition(long session) {
        this.session = session;
        keyboard.restartInput(this);
    }

    void selection(long session, int start, int end, int markedStart, int markedEnd) {
        if (session == this.session) keyboard.updateSelection(this, start, end, markedStart, markedEnd);
    }

    @Override public boolean onCheckIsTextEditor() {
        return input != 0;
    }

    @Override public InputConnection onCreateInputConnection(EditorInfo attributes) {
        if (input == 0) return null;
        attributes.inputType = input;
        attributes.imeOptions = EditorInfo.IME_ACTION_DONE | EditorInfo.IME_FLAG_NO_EXTRACT_UI
                | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING;
        return new Editor(session);
    }

    // GPUI owns the text. Keep only the IME's uncommitted composition.
    private final class Editor extends BaseInputConnection {
        private final long owner;
        private String composing;

        Editor(long owner) {
            super(GpuiSurface.this, true);
            this.owner = owner;
        }

        @Override public boolean setComposingText(CharSequence text, int cursor) {
            if (owner != session) return false;
            composing = text.toString();
            ime(owner, COMPOSE, composing, composing.length(), composing.length());
            return true;
        }

        @Override public boolean commitText(CharSequence text, int cursor) {
            composing = null;
            if (owner != session) return false;
            ime(owner, COMMIT, text.toString(), 0, 0);
            return true;
        }

        @Override public boolean finishComposingText() {
            return composing == null || commitText(composing, 1);
        }

        @Override public boolean setSelection(int start, int end) {
            if (owner != session || start < 0 || end < 0) return false;
            ime(owner, SELECT, "", start, end);
            return true;
        }

        @Override public boolean deleteSurroundingText(int before, int after) {
            if (owner != session || before < 0 || after < 0) return false;
            ime(owner, DELETE, "", before, after);
            return true;
        }

        @Override public boolean deleteSurroundingTextInCodePoints(int before, int after) {
            if (owner != session || before < 0 || after < 0) return false;
            ime(owner, DELETE_CODE_POINTS, "", before, after);
            return true;
        }

        @Override public boolean performEditorAction(int action) {
            if (owner != session || !finishComposingText()) return false;
            key(KeyEvent.KEYCODE_ENTER, KeyEvent.ACTION_DOWN, 0);
            key(KeyEvent.KEYCODE_ENTER, KeyEvent.ACTION_UP, 0);
            return true;
        }
    }
}
