package com.netguard.admin;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * Minimal pure-SDK ContentProvider that exposes downloaded update APKs strictly
 * from getCacheDir()/updates/ for the Android package installer (no AndroidX needed).
 */
public class ApkFileProvider extends ContentProvider {
    public static final String AUTHORITY = "com.netguard.admin.apkprovider";

    @Override public boolean onCreate() { return true; }

    @Override
    public String getType(Uri uri) {
        return "application/vnd.android.package-archive";
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (getContext() == null) throw new FileNotFoundException("No context");
        String seg = uri.getLastPathSegment();
        if (seg == null || seg.isEmpty() || seg.contains("..") || seg.contains("/") || !seg.endsWith(".apk")) {
            throw new FileNotFoundException("Invalid APK path");
        }
        File dir = new File(getContext().getCacheDir(), "updates");
        File target = new File(dir, seg);
        try {
            if (!target.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {
                throw new FileNotFoundException("Path traversal blocked");
            }
        } catch (Exception e) {
            throw new FileNotFoundException("Invalid file");
        }
        if (!target.exists() || !target.isFile()) {
            throw new FileNotFoundException("APK not found");
        }
        return ParcelFileDescriptor.open(target, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) { return null; }
    @Override public Uri insert(Uri uri, ContentValues values) { return null; }
    @Override public int delete(Uri uri, String selection, String[] selectionArgs) { return 0; }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) { return 0; }
}
