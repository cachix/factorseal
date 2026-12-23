package com.cachix.factorseal.android;

import static com.cachix.factorseal.android.AutofillForm.Role.IGNORED;
import static com.cachix.factorseal.android.AutofillForm.Role.OTHER;
import static com.cachix.factorseal.android.AutofillForm.Role.PASSWORD;
import static com.cachix.factorseal.android.AutofillForm.Role.UNKNOWN;
import static com.cachix.factorseal.android.AutofillForm.Role.USERNAME;
import static com.cachix.factorseal.android.AutofillForm.classify;
import static com.cachix.factorseal.android.AutofillForm.isNew;
import static com.cachix.factorseal.android.AutofillForm.sameFrame;
import static com.cachix.factorseal.android.AutofillForm.submitted;
import static com.cachix.factorseal.android.AutofillForm.trusted;
import static com.cachix.factorseal.android.AutofillForm.webOrigin;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import android.text.InputType;
import java.util.Arrays;
import org.junit.Test;

public final class AutofillFormTest {
    @Test public void explicitAutofillHintsTakePriority() {
        assertEquals(USERNAME, classify(0, "", "username", "password field"));
        assertEquals(USERNAME, classify(0, "", "emailAddress", ""));
        assertEquals(PASSWORD, classify(0, "", "newPassword", "username"));
        assertEquals(PASSWORD, classify(0, "", "current-password", ""));
        assertEquals(OTHER, classify(0, "", "postalCode", "login"));
    }

    @Test public void htmlControlsHandleSectionsAndScopes() {
        assertEquals(USERNAME, classify(0, "text", "section-main shipping username", ""));
        assertEquals(USERNAME, classify(0, "Email", "off", ""));
        assertEquals(PASSWORD, classify(0, "password", "on", ""));
        assertEquals(IGNORED, classify(0, "hidden", "username", ""));
        assertEquals(IGNORED, classify(0, "search", "password", ""));
    }

    @Test public void codeAndSearchFieldsAreNeverGuessed() {
        for (String name : new String[]{"search", "captcha", "smsOTP", "one-time-code"}) {
            assertEquals(IGNORED, classify(0, "", name, ""));
            assertEquals(IGNORED, classify(0, "", "", name));
        }
        assertEquals(UNKNOWN, classify(0, "text", "", "first"));
    }

    @Test public void nativeFieldsFallBackToTypesAndNames() {
        assertEquals(PASSWORD, classify(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD, "", "", ""));
        assertEquals(PASSWORD, classify(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD, "", "", ""));
        assertEquals(PASSWORD, classify(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD, "", "", ""));
        assertEquals(USERNAME, classify(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS, "", "", ""));
        assertEquals(USERNAME, classify(0, "", "", "login_field"));
        assertEquals(PASSWORD, classify(0, "", "", "pwd"));
    }

    @Test public void browserSitesRequireAnExplicitSecureScheme() {
        assertEquals("https://example.org", webOrigin("HTTPS", "example.org"));
        assertEquals("https://accounts.example.org:8443", webOrigin("https", "accounts.example.org:8443"));
        assertNull(webOrigin("http", "example.org"));
        assertNull(webOrigin(null, "example.org"));
        assertNull(webOrigin("https", null));
    }

    @Test public void browserAuthorityCannotContainCredentialsOrPaths() {
        for (String name : new String[]{"trusted.org@other.org", "trusted.org/path", "trusted.org?query",
                "trusted.org#other.org", "trusted.org:65536", " ", ""}) {
            assertNull(name, webOrigin("https", name));
        }
    }

    @Test public void framesAndEarlierSignInStepsAreScopedToTheSameOrigin() {
        assertTrue(sameFrame(null, null, null, null));
        assertTrue(sameFrame("example.org", "https", "example.org", "HTTPS"));
        assertFalse(sameFrame("example.org", "https", "example.org", "http"));
        assertFalse(sameFrame("example.org", "https", "example.org", null));
        assertFalse(sameFrame("example.org", "https", "other.example.org", "https"));
        assertFalse(sameFrame("example.org:8443", "https", "example.org", "https"));
        assertFalse(sameFrame(null, null, "example.org", "https"));
    }

    @Test public void changingAPasswordSavesTheNewOne() {
        assertEquals("new", submitted(Arrays.asList("old", "new", "new"), Arrays.asList(false, true, true)));
        assertEquals("new", submitted(Arrays.asList("old", "new", "new"), Arrays.asList(false, false, false)));
        assertEquals("new", submitted(Arrays.asList("old", "new"), Arrays.asList(false, true)));
        assertEquals("only", submitted(Arrays.asList("only"), Arrays.asList(false)));
        assertEquals("only", submitted(Arrays.asList("only", null), Arrays.asList(false, true)));
        assertEquals("same", submitted(Arrays.asList("same", "same"), Arrays.asList(false, false)));
        assertNull(submitted(Arrays.asList("old", "new"), Arrays.asList(false, false)));
        assertNull(submitted(Arrays.asList("old", "new", "typo"), Arrays.asList(false, true, true)));
        assertNull(submitted(Arrays.asList((String) null), Arrays.asList(false)));
        assertTrue(isNew("section-a new-password"));
        assertTrue(isNew("newPassword"));
        assertFalse(isNew("current-password"));
    }

    @Test public void websitesInsideAppsNeverCountAsTheApp() {
        assertTrue(trusted(false, null, false));
        assertFalse(trusted(false, "example.org", false));
        assertFalse(trusted(false, "example.org", true));
        assertFalse(trusted(false, null, true));
        assertTrue(trusted(true, "example.org", true));
    }

    @Test public void unknownAppsCannotClaimBrowserOrigins() {
        assertFalse(AutofillBrowsers.verified(null, "com.example.reader"));
        assertFalse(AutofillBrowsers.verified(null, "com.android.chrome.lookalike"));
    }
}
