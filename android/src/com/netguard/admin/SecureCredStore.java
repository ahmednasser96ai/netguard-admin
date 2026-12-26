package com.netguard.admin;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Encrypts per-router admin credentials using Android Keystore AES/GCM/NoPadding
 * so router passwords are never stored in plaintext inside SharedPreferences.
 */
public class SecureCredStore {
    private static final String PREFS = "netguard_router_profiles";
    private static final String KEY_ALIAS = "netguard_router_aes_key_v1";
    private static final String ANDROID_KS = "AndroidKeyStore";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private final SharedPreferences prefs;

    public SecureCredStore(Context context) {
        this.prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private SecretKey getOrCreateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(ANDROID_KS);
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) ks.getEntry(KEY_ALIAS, null)).getSecretKey();
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KS);
        kg.init(new KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build());
        return kg.generateKey();
    }

    private String encrypt(String plain) throws Exception {
        if (plain == null || plain.isEmpty()) return "";
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey());
        byte[] iv = cipher.getIV();
        byte[] ct = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        return Base64.encodeToString(iv, Base64.NO_WRAP) + ":" + Base64.encodeToString(ct, Base64.NO_WRAP);
    }

    private String decrypt(String blob) {
        if (blob == null || blob.isEmpty()) return "";
        try {
            String[] parts = blob.split(":", 2);
            if (parts.length != 2) return "";
            byte[] iv = Base64.decode(parts[0], Base64.NO_WRAP);
            byte[] ct = Base64.decode(parts[1], Base64.NO_WRAP);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), new GCMParameterSpec(128, iv));
            return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

    private static String profileKey(String gatewayKey) {
        String clean = (gatewayKey == null || gatewayKey.trim().isEmpty()) ? "default" : gatewayKey.trim();
        return "prof_" + clean.replaceAll("[^a-zA-Z0-9._-]", "_");
    }

    public boolean saveProfile(RouterModels.RouterCredentials creds) {
        try {
            JSONObject obj = new JSONObject();
            obj.put("driverId", creds.driverId);
            obj.put("baseUrl", creds.baseUrl);
            obj.put("username", creds.username);
            obj.put("passwordEnc", encrypt(creds.password));
            obj.put("trustLocalCert", creds.trustLocalCert);
            obj.put("gatewayKey", creds.gatewayKey);
            prefs.edit().putString(profileKey(creds.gatewayKey), obj.toString()).apply();
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public RouterModels.RouterCredentials loadProfile(String gatewayKey) {
        RouterModels.RouterCredentials out = new RouterModels.RouterCredentials();
        out.gatewayKey = (gatewayKey == null || gatewayKey.trim().isEmpty()) ? "192.168.1.1" : gatewayKey.trim();
        out.baseUrl = "https://" + out.gatewayKey;
        String raw = prefs.getString(profileKey(out.gatewayKey), null);
        if (raw == null || raw.isEmpty()) return out;
        try {
            JSONObject obj = new JSONObject(raw);
            out.driverId = obj.optString("driverId", "universal_web");
            out.baseUrl = obj.optString("baseUrl", out.baseUrl);
            out.username = obj.optString("username", "admin");
            out.password = decrypt(obj.optString("passwordEnc", ""));
            out.trustLocalCert = obj.optBoolean("trustLocalCert", true);
        } catch (Exception ignored) {}
        return out;
    }

    public void clearProfile(String gatewayKey) {
        prefs.edit().remove(profileKey(gatewayKey)).apply();
    }

    public boolean hasPassword(String gatewayKey) {
        RouterModels.RouterCredentials c = loadProfile(gatewayKey);
        return c.password != null && !c.password.isEmpty();
    }
}
