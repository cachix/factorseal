package com.cachix.factorseal.android;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.IntentSender;
import android.os.Build;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.Field;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.Presentations;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveInfo;
import android.service.autofill.SaveRequest;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import android.widget.RemoteViews;

import com.cachix.factorseal.R;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public final class FactorSealAutofill extends AutofillService {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    private static native boolean ready(String directory);

    @Override public void onFillRequest(FillRequest request, CancellationSignal signal, FillCallback callback) {
        Future<?> work = worker.submit(() -> {
            FillResponse response = null;
            try {
                List<FillContext> contexts = request.getFillContexts();
                if (!contexts.isEmpty() && !signal.isCanceled()) {
                    AutofillForm form = AutofillForm.read(this, contexts.get(contexts.size() - 1).getStructure(), false);
                    if (form != null && !signal.isCanceled() && ready(FactorSealApplication.vaultDirectory(this))) {
                        response = response(form);
                    }
                }
            } catch (RuntimeException invalid) {
                // A malformed or stale structure cannot authorize a fill.
            }
            if (!signal.isCanceled()) callback.onSuccess(response);
        });
        signal.setOnCancelListener(() -> work.cancel(false));
    }

    private FillResponse response(AutofillForm form) {
        // Android attaches the current AssistStructure when the user chooses the dataset.
        Intent intent = new Intent(this, AutofillActivity.class);
        int flags = Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0;
        IntentSender auth = PendingIntent.getActivity(this, 0, intent, flags).getIntentSender();
        FillResponse.Builder response = new FillResponse.Builder()
                .addDataset(dataset(this, form, null, null, auth));
        AutofillId[] usernames = form.usernames.toArray(new AutofillId[0]);
        AutofillId[] passwords = form.passwords.toArray(new AutofillId[0]);
        SaveInfo.Builder save;
        if (passwords.length > 0) {
            save = new SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_USERNAME | SaveInfo.SAVE_DATA_TYPE_PASSWORD, passwords);
            if (usernames.length > 0) save.setOptionalIds(usernames);
            save.setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE);
        } else {
            save = new SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_USERNAME, usernames);
            save.setFlags(SaveInfo.FLAG_DELAY_SAVE);
        }
        return response.setSaveInfo(save.build()).build();
    }

    @SuppressWarnings("deprecation")
    static Dataset dataset(Context context, AutofillForm form, String username, String password, IntentSender auth) {
        RemoteViews menu = new RemoteViews(context.getPackageName(), R.layout.autofill_suggestion);
        menu.setTextViewText(R.id.title, context.getString(R.string.autofill_suggestion));
        menu.setTextViewText(R.id.detail, form.label);
        Dataset.Builder entry = Build.VERSION.SDK_INT >= 33
                ? new Dataset.Builder(new Presentations.Builder().setMenuPresentation(menu).build())
                : new Dataset.Builder(menu);
        for (AutofillId id : form.usernames) set(entry, id, username);
        for (AutofillId id : form.passwords) set(entry, id, password);
        if (auth != null) entry.setAuthentication(auth);
        return entry.build();
    }

    @SuppressWarnings("deprecation")
    private static void set(Dataset.Builder entry, AutofillId id, String text) {
        AutofillValue value = text == null ? null : AutofillValue.forText(text);
        if (Build.VERSION.SDK_INT >= 33) {
            Field.Builder field = new Field.Builder();
            if (value != null) field.setValue(value);
            entry.setField(id, field.build());
        } else {
            entry.setValue(id, value);
        }
    }

    // A save can outlive this service. Only the single-use token crosses the process boundary.
    private static final long SAVE_LIFETIME_MS = 120_000;
    private static final Map<String, PendingSave> SAVES = new ConcurrentHashMap<>();

    private static final class PendingSave {
        final long expires = SystemClock.elapsedRealtime() + SAVE_LIFETIME_MS;
        final String request;

        PendingSave(String request) {
            this.request = request;
        }
    }

    static String takeSave(String token) {
        PendingSave save = SAVES.remove(token);
        return save != null && SystemClock.elapsedRealtime() < save.expires ? save.request : null;
    }

    @Override public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        worker.execute(() -> {
            IntentSender sender;
            try {
                sender = save(request.getFillContexts());
            } catch (RuntimeException invalid) {
                sender = null;
            }
            if (sender == null) callback.onFailure(null);
            else callback.onSuccess(sender);
        });
    }

    private IntentSender save(List<FillContext> contexts) {
        if (contexts.isEmpty()) return null;
        AutofillForm form = AutofillForm.read(this, contexts.get(contexts.size() - 1).getStructure(), true);
        if (form == null || !ready(FactorSealApplication.vaultDirectory(this))) return null;
        for (int i = contexts.size() - 2; i >= 0 && form.needsUsername(); i--) {
            form.mergeUsername(AutofillForm.read(this, contexts.get(i).getStructure(), true));
        }
        String payload = form.request(true);
        if (payload == null) return null;
        String token = UUID.randomUUID().toString();
        Intent intent = new Intent(this, AutofillActivity.class).setIdentifier(token);
        IntentSender sender = PendingIntent.getActivity(this, 0, intent,
                PendingIntent.FLAG_ONE_SHOT | PendingIntent.FLAG_IMMUTABLE).getIntentSender();
        SAVES.put(token, new PendingSave(payload));
        new Handler(Looper.getMainLooper()).postDelayed(() -> SAVES.remove(token), SAVE_LIFETIME_MS);
        return sender;
    }

    @Override public void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
