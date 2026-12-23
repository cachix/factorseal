package com.cachix.factorseal.android;

import android.app.assist.AssistStructure;
import android.content.Context;
import android.content.pm.PackageManager;
import android.text.InputType;
import android.util.Pair;
import android.view.View;
import android.view.ViewStructure;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;

import org.json.JSONException;
import org.json.JSONObject;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/** Converts Android's view hierarchy into one sign-in, scoped to a single frame origin. */
final class AutofillForm {
    enum Role { USERNAME, PASSWORD, UNKNOWN, OTHER, IGNORED }

    final List<AutofillId> usernames = new ArrayList<>();
    final List<AutofillId> passwords = new ArrayList<>();
    /** Where a saved password goes. Never a new password beside the current one. */
    final List<AutofillId> fillable = new ArrayList<>();
    final String label;
    private final String app;
    private final String origin;
    private final String domain;
    private final String scheme;
    private String username;
    private String password;

    private static final class Field {
        final AssistStructure.ViewNode view;
        final Role role;
        final String domain;
        final String scheme;
        final boolean fresh;

        Field(AssistStructure.ViewNode view, Role role, String domain, String scheme, boolean fresh) {
            this.view = view;
            this.role = role;
            this.domain = domain;
            this.scheme = scheme;
            this.fresh = fresh;
        }

        String value() {
            AutofillValue value = view.getAutofillValue();
            if (value == null || !value.isText()) return null;
            CharSequence text = value.getTextValue();
            return text == null || text.length() == 0 ? null : text.toString();
        }
    }

    private AutofillForm(String app, String origin, String label, Field primary) {
        this.app = app;
        this.origin = origin;
        this.label = label;
        domain = primary.domain;
        scheme = primary.scheme;
    }

    static AutofillForm read(Context context, AssistStructure structure, boolean saving) {
        if (structure == null || structure.getActivityComponent() == null) return null;
        String app = structure.getActivityComponent().getPackageName();
        if (app.equals(context.getPackageName())) return null;
        List<Field> fields = new ArrayList<>();
        for (int i = 0; i < structure.getWindowNodeCount(); i++) {
            collect(structure.getWindowNodeAt(i).getRootViewNode(), null, null, fields);
        }
        if (fields.isEmpty()) return null;
        PackageManager manager = context.getPackageManager();
        boolean browser = AutofillBrowsers.verified(manager, app);
        fields.removeIf(field -> !trusted(browser, field.domain, field.view.getHtmlInfo() != null));

        Field primary = null;
        for (Field field : fields) {
            if (field.role == Role.PASSWORD) {
                primary = field;
                break;
            }
            if (primary == null && field.role == Role.USERNAME) primary = field;
        }
        if (primary == null) return null;

        String origin = browser ? webOrigin(primary.scheme, primary.domain) : null;
        if (origin == null && (browser || AutofillBrowsers.browses(manager, app))) return null;
        String label = browser ? origin : appLabel(manager, app);
        AutofillForm form = new AutofillForm(app, origin, label, primary);
        Field previous = null;
        Field guess = null;
        List<Field> secrets = new ArrayList<>();
        for (Field field : fields) {
            if (!sameFrame(form.domain, form.scheme, field.domain, field.scheme)) continue;
            if (field.role == Role.PASSWORD) {
                if (form.passwords.isEmpty() && previous != null && previous.role == Role.UNKNOWN) {
                    guess = previous;
                }
                form.passwords.add(field.view.getAutofillId());
                secrets.add(field);
            } else if (field.role == Role.USERNAME) {
                form.usernames.add(field.view.getAutofillId());
                if (saving && form.username == null) form.username = field.value();
            }
            previous = field;
        }
        if (form.usernames.isEmpty() && guess != null) {
            form.usernames.add(guess.view.getAutofillId());
            if (saving) form.username = guess.value();
        }
        List<Boolean> fresh = new ArrayList<>();
        List<String> values = new ArrayList<>();
        for (Field field : secrets) {
            fresh.add(field.fresh);
            values.add(saving ? field.value() : null);
        }
        int current = fresh.indexOf(false);
        if (current < 0) form.fillable.addAll(form.passwords);
        else form.fillable.add(form.passwords.get(current));
        if (saving) form.password = submitted(values, fresh);
        return form;
    }

    /** The password this form sets. A form that changes one also holds the old one. */
    static String submitted(List<String> values, List<Boolean> fresh) {
        Set<String> marked = new HashSet<>();
        Set<String> seen = new HashSet<>();
        Set<String> repeated = new HashSet<>();
        for (int i = 0; i < values.size(); i++) {
            String value = values.get(i);
            if (value == null) continue;
            if (fresh.get(i)) marked.add(value);
            if (!seen.add(value)) repeated.add(value);
        }
        // Without a clear answer, offer nothing instead of saving the wrong password.
        Set<String> choice = !marked.isEmpty() ? marked : seen.size() == 1 ? seen : repeated;
        return choice.size() == 1 ? choice.iterator().next() : null;
    }

    static boolean isNew(String hints) {
        for (String token : hints.toLowerCase(Locale.ROOT).split("\\s+")) {
            if (token.equals("new-password") || token.equals("newpassword")) return true;
        }
        return false;
    }

    /** Any app can show any website, so only a verified browser may ask on behalf of web content. */
    static boolean trusted(boolean browser, String domain, boolean html) {
        return browser || (domain == null && !html);
    }

    static boolean sameFrame(String domain, String scheme, String otherDomain, String otherScheme) {
        return Objects.equals(domain, otherDomain)
                && (scheme == null ? otherScheme == null : scheme.equalsIgnoreCase(otherScheme));
    }

    boolean needsUsername() {
        return username == null;
    }

    void mergeUsername(AutofillForm earlier) {
        if (earlier != null && username == null && app.equals(earlier.app)
                && sameFrame(domain, scheme, earlier.domain, earlier.scheme)) {
            username = earlier.username;
        }
    }

    String request(boolean saving) {
        if (saving && password == null) return null;
        try {
            JSONObject site = new JSONObject();
            if (origin == null) site.put("app", app);
            else site.put("web", origin);
            JSONObject request = new JSONObject().put("site", site).put("label", label);
            if (saving) {
                request.put("username", username == null ? "" : username);
                request.put("password", password);
            }
            return request.toString();
        } catch (JSONException invalid) {
            return null;
        }
    }

    static String webOrigin(String scheme, String domain) {
        if (!"https".equalsIgnoreCase(scheme) || domain == null) return null;
        try {
            URI uri = new URI("https://" + domain);
            if (!domain.equals(uri.getRawAuthority()) || uri.getHost() == null
                    || uri.getUserInfo() != null || uri.getPort() > 65535) return null;
            return uri.toString();
        } catch (URISyntaxException invalid) {
            return null;
        }
    }

    @SuppressWarnings("deprecation")
    private static String appLabel(PackageManager manager, String app) {
        try {
            String label = manager.getApplicationLabel(manager.getApplicationInfo(app, 0)).toString();
            return label.equals(app) ? app : label + " (" + app + ")";
        } catch (PackageManager.NameNotFoundException unavailable) {
            return app;
        }
    }

    private static void collect(AssistStructure.ViewNode node, String domain, String scheme, List<Field> fields) {
        if (node.getVisibility() != View.VISIBLE) return;
        if (node.getWebDomain() != null) {
            domain = node.getWebDomain();
            scheme = node.getWebScheme();
        }
        if (node.getAutofillId() != null && node.getAutofillType() == View.AUTOFILL_TYPE_TEXT) {
            String type = "";
            String autocomplete = "";
            StringBuilder words = new StringBuilder().append(node.getIdEntry()).append(' ').append(node.getHint());
            ViewStructure.HtmlInfo html = node.getHtmlInfo();
            if (html != null && "input".equalsIgnoreCase(html.getTag()) && html.getAttributes() != null) {
                for (Pair<String, String> attribute : html.getAttributes()) {
                    if (attribute.first == null || attribute.second == null) continue;
                    switch (attribute.first.toLowerCase(Locale.ROOT)) {
                        case "type": type = attribute.second; break;
                        case "autocomplete": autocomplete = attribute.second; break;
                        case "name":
                        case "id": words.append(' ').append(attribute.second); break;
                        default: break;
                    }
                }
            }
            String[] hints = node.getAutofillHints();
            if (hints != null) autocomplete += " " + String.join(" ", hints);
            Role role = classify(node.getInputType(), type, autocomplete, words.toString());
            if (role != Role.IGNORED) fields.add(new Field(node, role, domain, scheme, isNew(autocomplete)));
        }
        for (int i = 0; i < node.getChildCount(); i++) collect(node.getChildAt(i), domain, scheme, fields);
    }

    static Role classify(int input, String type, String hints, String words) {
        type = type.toLowerCase(Locale.ROOT);
        hints = hints.toLowerCase(Locale.ROOT);
        words = words.toLowerCase(Locale.ROOT);
        switch (type) {
            case "hidden": case "submit": case "button": case "checkbox":
            case "radio": case "search": case "file": case "image": case "reset":
                return Role.IGNORED;
            default: break;
        }
        String description = hints + " " + words;
        if (description.contains("search") || description.contains("one-time-code")
                || description.contains("otp") || description.contains("captcha")) return Role.IGNORED;

        Role hint = Role.UNKNOWN;
        for (String token : hints.split("\\s+")) {
            switch (token) {
                case "password": case "current-password": case "new-password": case "newpassword":
                    return Role.PASSWORD;
                case "username": case "newusername": case "emailaddress": case "email":
                    hint = Role.USERNAME;
                    break;
                case "": case "on": case "off": case "shipping": case "billing": case "home":
                case "work": case "mobile": case "fax": case "pager": case "webauthn":
                    break;
                default:
                    if (!token.startsWith("section-") && hint == Role.UNKNOWN) hint = Role.OTHER;
            }
        }
        if (hint != Role.UNKNOWN) return hint;
        int kind = input & InputType.TYPE_MASK_CLASS;
        int variation = input & InputType.TYPE_MASK_VARIATION;
        if (type.equals("password") || (kind == InputType.TYPE_CLASS_TEXT
                && (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD
                    || variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                    || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD))
                || (kind == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD)) {
            return Role.PASSWORD;
        }
        if (type.equals("email") || (kind == InputType.TYPE_CLASS_TEXT
                && (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
                    || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS))) return Role.USERNAME;
        if (words.contains("password") || words.contains("passwd") || words.contains("pwd")) return Role.PASSWORD;
        if (words.contains("user") || words.contains("mail") || words.contains("login")
                || words.contains("identifier")) return Role.USERNAME;
        return Role.UNKNOWN;
    }
}
