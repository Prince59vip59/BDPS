package com.bad.team.back;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.view.View;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Iterator;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import java.net.URL;
import javax.net.ssl.HttpsURLConnection;

public final class IntegrityGuard {
    private static final String DEFAULT_TELEGRAM_CHANNEL = "https://t.me/BADTEAMBACK";
    private static final String DEFAULT_BAN_MESSAGE =
            "This installation failed integrity verification.";
    private static final String RAW_MANIFEST_BASE =
            "https://raw.githubusercontent.com/Prince59vip59/BDPS/main/manifests/v";
    private static final String[] TARGET_ENTRIES = {
            "AndroidManifest.xml",
            "resources.arsc",
            "classes.dex",
            "res/layout/main.xml",
            "assets/bg_video.mp4",
            "assets/BADBACKBADBACK",
            "assets/BADHD",
            "assets/BADTM",
            "res/drawable/bad_team_back.png",
            "assets/badteam.png",
            "lib/arm64-v8a/libBadTeam.so",
            "lib/armeabi-v7a/libBadTeam.so",
            "lib/x86/libBadTeam.so",
            "lib/x86_64/libBadTeam.so"
    };

    private IntegrityGuard() {
    }

    public static void verify(final Activity activity) {
        if (activity == null) {
            throw new IllegalArgumentException("activity must not be null");
        }

        try {
            BadTeam.markVerified(false);
        } catch (LinkageError error) {
            postBanDialog(activity, DEFAULT_BAN_MESSAGE, DEFAULT_TELEGRAM_CHANNEL);
            return;
        }

        Thread verifier = new Thread(new Runnable() {
            @Override
            public void run() {
                String channel = DEFAULT_TELEGRAM_CHANNEL;
                String message = DEFAULT_BAN_MESSAGE;
                try {
                    JSONObject manifest = fetchManifest(activity);
                    channel = nonEmptyString(manifest, "telegramChannel",
                            DEFAULT_TELEGRAM_CHANNEL);
                    message = nonEmptyString(manifest, "banMessage",
                            DEFAULT_BAN_MESSAGE);
                    verifyManifest(activity, manifest);
                    BadTeam.markVerified(true);
                    if (!BadTeam.isGuardPassed()) {
                        throw new IntegrityException("Native guard did not accept verification");
                    }
                    return;
                } catch (Exception | LinkageError error) {
                    try {
                        BadTeam.markVerified(false);
                    } catch (LinkageError ignored) {
                        // A missing native guard must remain a failed verification.
                    }
                    final String failureMessage = message;
                    final String failureChannel = channel;
                    postBanDialog(activity, failureMessage, failureChannel);
                }
            }
        }, "integrity-guard");
        verifier.start();
    }

    private static void postBanDialog(final Activity activity, final String message,
                                      final String channel) {
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                showBanDialog(activity, message, channel);
            }
        });
    }

    private static JSONObject fetchManifest(Context context)
            throws IOException, JSONException, PackageManager.NameNotFoundException {
        long versionCode = getVersionCode(context);
        URL url = new URL(RAW_MANIFEST_BASE + versionCode + ".json?cacheBust="
                + System.currentTimeMillis());
        HttpsURLConnection connection = null;
        InputStream input = null;
        try {
            connection = (HttpsURLConnection) url.openConnection();
            connection.setConnectTimeout(10000);
            connection.setReadTimeout(15000);
            connection.setUseCaches(false);
            connection.setRequestProperty("Cache-Control", "no-cache, no-store");
            connection.setRequestProperty("Pragma", "no-cache");
            connection.setRequestProperty("Accept", "application/json");
            input = connection.getInputStream();
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int total = 0;
            int count;
            while ((count = input.read(buffer)) != -1) {
                total += count;
                if (total > 1024 * 1024) {
                    throw new IOException("Manifest exceeds the maximum size");
                }
                output.write(buffer, 0, count);
            }
            return new JSONObject(new String(output.toByteArray(), "UTF-8"));
        } finally {
            closeQuietly(input);
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static void verifyManifest(Context context, JSONObject manifest)
            throws JSONException, IOException, NoSuchAlgorithmException,
            PackageManager.NameNotFoundException {
        long installedVersion = getVersionCode(context);
        long manifestVersion = manifest.getLong("versionCode");
        long minSupportedVersion = manifest.getLong("minSupportedVersion");
        if (manifestVersion != installedVersion || minSupportedVersion < 1
                || installedVersion < minSupportedVersion) {
            throw new IntegrityException("Unsupported or mismatched app version");
        }

        JSONObject expectedFiles = manifest.getJSONObject("files");
        ZipFile apk = null;
        try {
            apk = new ZipFile(context.getApplicationInfo().sourceDir);
            int verifiedEntries = 0;
            for (String target : TARGET_ENTRIES) {
                ZipEntry entry = apk.getEntry(target);
                boolean hasExpectedHash = expectedFiles.has(target);
                if (entry == null) {
                    if (hasExpectedHash) {
                        throw new IntegrityException("Manifest references a missing APK entry");
                    }
                    continue;
                }
                if (!hasExpectedHash) {
                    throw new IntegrityException("Manifest is missing an APK entry hash");
                }
                String expectedHash = expectedFiles.getString(target);
                if (!expectedHash.matches("(?i)[0-9a-f]{64}")) {
                    throw new IntegrityException("Manifest contains an invalid SHA-256 digest");
                }
                String actualHash = sha256(apk, entry);
                if (!actualHash.equalsIgnoreCase(expectedHash)) {
                    throw new IntegrityException("APK entry integrity check failed");
                }
                verifiedEntries++;
            }
            Iterator<String> keys = expectedFiles.keys();
            while (keys.hasNext()) {
                String key = keys.next();
                if (!isTargetEntry(key)) {
                    throw new IntegrityException("Manifest contains an unexpected APK entry");
                }
            }
            if (verifiedEntries == 0) {
                throw new IntegrityException("Manifest contains no verifiable APK entries");
            }
        } finally {
            if (apk != null) {
                apk.close();
            }
        }
    }

    private static boolean isTargetEntry(String candidate) {
        for (String target : TARGET_ENTRIES) {
            if (target.equals(candidate)) {
                return true;
            }
        }
        return false;
    }

    private static String sha256(ZipFile apk, ZipEntry entry)
            throws IOException, NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        InputStream input = null;
        try {
            input = apk.getInputStream(entry);
            byte[] buffer = new byte[8192];
            int count;
            while ((count = input.read(buffer)) != -1) {
                digest.update(buffer, 0, count);
            }
        } finally {
            closeQuietly(input);
        }

        StringBuilder result = new StringBuilder(64);
        for (byte value : digest.digest()) {
            result.append(String.format(Locale.US, "%02X", value & 0xff));
        }
        return result.toString();
    }

    private static long getVersionCode(Context context)
            throws PackageManager.NameNotFoundException {
        PackageInfo info = context.getPackageManager().getPackageInfo(
                context.getPackageName(), 0);
        if (Build.VERSION.SDK_INT >= 28) {
            return info.getLongVersionCode();
        }
        return info.versionCode;
    }

    private static String nonEmptyString(JSONObject object, String key, String fallback)
            throws JSONException {
        String value = object.optString(key, fallback);
        return value == null || value.trim().isEmpty() ? fallback : value;
    }

    private static void closeQuietly(InputStream input) {
        if (input != null) {
            try {
                input.close();
            } catch (IOException ignored) {
                // The primary verification result takes precedence over close errors.
            }
        }
    }

    private static void showBanDialog(final Activity activity, String message, String channel) {
        if (activity.isFinishing() || (Build.VERSION.SDK_INT >= 17 && activity.isDestroyed())) {
            exitProcess();
            return;
        }

        final String telegramChannel = channel;
        AlertDialog dialog = new AlertDialog.Builder(activity)
                .setTitle("Integrity verification failed")
                .setMessage(message + "\n\nContact: " + telegramChannel)
                .setCancelable(false)
                .setPositiveButton("Telegram", (DialogInterface.OnClickListener) null)
                .setNegativeButton("Exit", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialogInterface, int which) {
                        exitProcess();
                    }
                })
                .create();
        dialog.setCancelable(false);
        dialog.setCanceledOnTouchOutside(false);
        dialog.setOnShowListener(new DialogInterface.OnShowListener() {
            @Override
            public void onShow(DialogInterface dialogInterface) {
                dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(
                        new View.OnClickListener() {
                            @Override
                            public void onClick(View view) {
                                try {
                                    activity.startActivity(new Intent(Intent.ACTION_VIEW,
                                            Uri.parse(telegramChannel)));
                                } catch (ActivityNotFoundException ignored) {
                                    // Keep the non-cancelable dialog open so the user can exit.
                                }
                            }
                        });
            }
        });
        dialog.show();
    }

    private static void exitProcess() {
        android.os.Process.killProcess(android.os.Process.myPid());
        System.exit(1);
    }

    private static final class IntegrityException extends IOException {
        IntegrityException(String message) {
            super(message);
        }
    }
}
