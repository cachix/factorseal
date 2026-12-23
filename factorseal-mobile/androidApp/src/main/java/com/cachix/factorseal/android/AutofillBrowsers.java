package com.cachix.factorseal.android;

import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;

/** Only browsers signed by these publishers may assert a web origin. */
final class AutofillBrowsers {
    private AutofillBrowsers() {}

    /** Apps that open any website. Their own identity never stands for the site on screen. */
    static boolean browses(PackageManager manager, String name) {
        Intent open = new Intent(Intent.ACTION_VIEW, Uri.parse("https://example.org"))
                .addCategory(Intent.CATEGORY_BROWSABLE).setPackage(name);
        return manager.resolveActivity(open, 0) != null;
    }

    static boolean verified(PackageManager manager, String name) {
        switch (name) {
            case "app.vanadium.browser":
                return signed(manager, name, "C6ADB8B83C6D4C17D292AFDE56FD488A51D316FF8F2C11C5410223BFF8A7DBB3");
            case "com.android.chrome":
                return signed(manager, name, "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83");
            case "com.brave.browser":
                return signed(manager, name, "9C2DB70513515FDBFBBC585B3EDF3D7123D4DC67C94FFD306361C1D79BBF18AC");
            case "com.brave.browser_beta":
                return signed(manager, name, "9C2DB70513515FDBFBBC585B3EDF3D7123D4DC67C94FFD306361C1D79BBF18AC");
            case "com.brave.browser_nightly":
                return signed(manager, name, "9C2DB70513515FDBFBBC585B3EDF3D7123D4DC67C94FFD306361C1D79BBF18AC");
            case "com.chrome.beta":
                return signed(manager, name, "DA633D34B69E63AE2103B49D53CE052FC5F7F3C53AAB94FDC2A208BDFD14249C")
                        || signed(manager, name, "3D7A1223019AA39D9EA0E3436AB7C0896BFB4FB679F4DE5FE7C23F326C8F994A");
            case "com.chrome.canary":
                return signed(manager, name, "2019DFA1FB23EFBF70C5BCD1443C5BEAB04F3F2FF4366E9AC1E3457639A24CFC");
            case "com.chrome.dev":
                return signed(manager, name, "9044EE5FEE4BBC5E21DD44665431C4EB1F1F71A32716A0BC927BCBB39233CABF")
                        || signed(manager, name, "3D7A1223019AA39D9EA0E3436AB7C0896BFB4FB679F4DE5FE7C23F326C8F994A");
            case "com.duckduckgo.mobile.android":
                return signed(manager, name, "BB7BB31C573C46A1DA7FC5C528A6ACF432108456FEEC50810C7F33694EB3D2D4");
            case "com.microsoft.emmx":
                return signed(manager, name, "01E1999710A82C2749B4D50C445DC85D670B6136089D0A766A73827C82A1EAC9");
            case "com.opera.browser":
                return signed(manager, name, "5D6AFBF87F652AF04647ADA0DF634CF22370900B164B09D50BD23AA2CB5285B8");
            case "com.sec.android.app.sbrowser":
                return signed(manager, name, "34DF0E7A9F1CF1892E45C056B4973CD81CCF148A4050D11AEA4AC5A65F900A42");
            case "com.sec.android.app.sbrowser.beta":
                return signed(manager, name, "34DF0E7A9F1CF1892E45C056B4973CD81CCF148A4050D11AEA4AC5A65F900A42");
            case "com.vivaldi.browser":
                return signed(manager, name, "E8A78544655BA8C09817F732768F5689B1662EC4B2BC5A0BC0EC138D33CA3D1E");
            case "org.chromium.chrome":
                return signed(manager, name, "C6ADB8B83C6D4C17D292AFDE56FD488A51D316FF8F2C11C5410223BFF8A7DBB3");
            case "org.mozilla.fenix":
                return signed(manager, name, "5004779088E7F988D5BC5CC5F8798FEBF4F8CD084A1B2A46EFD4C8EE4AEAF211");
            case "org.mozilla.firefox":
                return signed(manager, name, "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04");
            case "org.mozilla.firefox_beta":
                return signed(manager, name, "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04");
            case "org.mozilla.focus":
                return signed(manager, name, "6203A473BE36D64EE37F87FA500EDBC79EAB930610AB9B9FA4CA7D5C1F1B4FFC");
            case "org.mozilla.klar":
                return signed(manager, name, "6203A473BE36D64EE37F87FA500EDBC79EAB930610AB9B9FA4CA7D5C1F1B4FFC");

            default:
                return false;
        }
    }

    private static boolean signed(PackageManager manager, String name, String digest) {
        byte[] bytes = new byte[32];
        for (int i = 0; i < bytes.length; i++) {
            int offset = i * 2;
            bytes[i] = (byte) Integer.parseInt(digest.substring(offset, offset + 2), 16);
        }
        return manager.hasSigningCertificate(name, bytes, PackageManager.CERT_INPUT_SHA256);
    }
}
