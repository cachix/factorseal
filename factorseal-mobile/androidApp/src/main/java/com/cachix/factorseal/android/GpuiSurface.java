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

    // gpui_android::EditorHint, not Android action IDs.
    static final int DONE = 0, NEXT = 1, NUMERIC_NEXT = 2, NEWLINE = 3, SEARCH = 4;

    private final InputMethodManager keyboard;
    private final int[] points = new int[32 * 3];
    private long session;
    private int input;
    private boolean visible;
    private int hint;
    private Editor connection;

    GpuiSurface(Context context) {
        super(context);
        keyboard = context.getSystemService(InputMethodManager.class);
        setFocusableInTouchMode(true);
        // Using a physical keyboard must not tint the whole app. GPUI marks its own focus.
        setDefaultFocusHighlightEnabled(false);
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
        if (input != 0 && event.isCtrlPressed() && event.getKeyCode() == KeyEvent.KEYCODE_V) {
            if (action == KeyEvent.ACTION_DOWN) paste();
            return true;
        }
        key(event.getKeyCode(), action, event.getMetaState());
        return true;
    }

    private void paste() {
        String text = SensitiveClipboard.paste(getContext());
        if (text != null) ime(session, COMMIT, text, 0, 0);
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
        connection = null;
        input = 0;
        keyboard.hideSoftInputFromWindow(getWindowToken(), 0);
    }

    void keyboardVisible(boolean shown) {
        if (visible && !shown && input != 0) ime(session, DISMISSED, "", 0, 0);
        visible = shown;
    }

    void resetComposition(long session) {
        this.session = session;
        connection = null;
        keyboard.restartInput(this);
    }

    void editorHint(int hint) {
        this.hint = hint;
        // GPUI can switch fields without hiding the keyboard. Reject input from
        // the old connection before asking the IME for the new field's layout.
        connection = null;
        if (input != 0) keyboard.restartInput(this);
    }

    static int editorOptions(int hint) {
        int action;
        switch (hint) {
            case NEXT:
            case NUMERIC_NEXT: action = EditorInfo.IME_ACTION_NEXT; break;
            case NEWLINE: action = EditorInfo.IME_ACTION_NONE | EditorInfo.IME_FLAG_NO_ENTER_ACTION; break;
            case SEARCH: action = EditorInfo.IME_ACTION_SEARCH; break;
            default: action = EditorInfo.IME_ACTION_DONE;
        }
        return action | EditorInfo.IME_FLAG_NO_EXTRACT_UI | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING;
    }

    static int editorType(int hint, int input) {
        if (hint == NUMERIC_NEXT) return InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD;
        if (hint == NEWLINE) return input | InputType.TYPE_TEXT_FLAG_MULTI_LINE;
        return input;
    }

    void selection(long session, int start, int end, int markedStart, int markedEnd) {
        if (session == this.session) keyboard.updateSelection(this, start, end, markedStart, markedEnd);
    }

    @Override public boolean onCheckIsTextEditor() {
        return input != 0;
    }

    @Override public InputConnection onCreateInputConnection(EditorInfo attributes) {
        if (input == 0) return null;
        attributes.inputType = editorType(hint, input);
        attributes.imeOptions = editorOptions(hint);
        connection = new Editor(session);
        return connection;
    }

    // GPUI owns the text. Keep only the IME's uncommitted composition.
    private final class Editor extends BaseInputConnection {
        private final long owner;
        private String composing;

        Editor(long owner) {
            super(GpuiSurface.this, true);
            this.owner = owner;
        }

        private boolean active() {
            return connection == this && owner == session;
        }

        @Override public boolean setComposingText(CharSequence text, int cursor) {
            if (!active()) return false;
            composing = text.toString();
            ime(owner, COMPOSE, composing, composing.length(), composing.length());
            return true;
        }

        @Override public boolean commitText(CharSequence text, int cursor) {
            composing = null;
            if (!active()) return false;
            ime(owner, COMMIT, text.toString(), 0, 0);
            return true;
        }

        @Override public boolean finishComposingText() {
            return composing == null || commitText(composing, 1);
        }

        @Override public boolean setSelection(int start, int end) {
            if (!active() || start < 0 || end < 0) return false;
            ime(owner, SELECT, "", start, end);
            return true;
        }

        @Override public boolean deleteSurroundingText(int before, int after) {
            if (!active() || before < 0 || after < 0) return false;
            ime(owner, DELETE, "", before, after);
            return true;
        }

        @Override public boolean deleteSurroundingTextInCodePoints(int before, int after) {
            if (!active() || before < 0 || after < 0) return false;
            ime(owner, DELETE_CODE_POINTS, "", before, after);
            return true;
        }

        @Override public boolean sendKeyEvent(KeyEvent event) {
            if (!active()) return false;
            // Some IMEs send digits and Backspace as keys. Do not post these
            // to a different editor after focus has moved.
            return event.isSystem() ? super.sendKeyEvent(event) : dispatchKeyEvent(event);
        }

        // GPUI has no text toolbar on Android. Keyboards offer Paste themselves.
        @Override public boolean performContextMenuAction(int id) {
            if (id != android.R.id.paste && id != android.R.id.pasteAsPlainText) return false;
            if (!active() || !finishComposingText()) return false;
            paste();
            return true;
        }

        @Override public boolean performEditorAction(int action) {
            if (!active() || !finishComposingText()) return false;
            key(KeyEvent.KEYCODE_ENTER, KeyEvent.ACTION_DOWN, 0);
            key(KeyEvent.KEYCODE_ENTER, KeyEvent.ACTION_UP, 0);
            return true;
        }
    }
}
