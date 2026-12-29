package com.cachix.factorseal.android;

import android.app.assist.AssistStructure;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.view.autofill.AutofillManager;

/** Hosts the Rust autofill screen for a single Android authentication or save request. */
public final class AutofillActivity extends GpuiActivity {
    private AutofillForm form;
    private String request;

    @Override protected void onCreate(Bundle state) {
        try {
            Intent intent = getIntent();
            String token = intent.getIdentifier();
            if (token != null) {
                request = FactorSealAutofill.takeSave(token);
            } else {
                form = AutofillForm.read(this, structure(intent), false);
                if (form != null) request = form.request(false);
            }
        } catch (RuntimeException invalid) {
            request = null;
        }
        super.onCreate(state);
        request = null;
    }

    @SuppressWarnings("deprecation")
    private static AssistStructure structure(Intent intent) {
        String key = AutofillManager.EXTRA_ASSIST_STRUCTURE;
        if (Build.VERSION.SDK_INT >= 33) return intent.getParcelableExtra(key, AssistStructure.class);
        return intent.getParcelableExtra(key);
    }

    @Override protected boolean isAutofill() {
        return true;
    }

    @Override public String autofillRequest() {
        return request;
    }

    @Override public void finishAutofill(String username, String password) {
        if (isFinishing() || isDestroyed()) return;
        if (form != null && username != null && password != null) {
            Intent result = new Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT,
                    FactorSealAutofill.dataset(this, form, username, password, null));
            setResult(RESULT_OK, result);
        }
        finish();
    }
}
