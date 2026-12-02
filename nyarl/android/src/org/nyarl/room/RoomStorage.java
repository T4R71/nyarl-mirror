package org.nyarl.room;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.io.File;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class RoomStorage {
    private static final String ALIAS = "room.device.v6";
    static synchronized void initialize(Context context) throws Exception {
        File directory = new File(context.getNoBackupFilesDir(), "rooms-v6");
        SharedPreferences prefs = context.getSharedPreferences("room-device", Context.MODE_PRIVATE);
        String wrapped = prefs.getString("wrapped", null);
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (!store.containsAlias(ALIAS)) {
            if (wrapped != null || directory.exists()) throw new IllegalStateException("无法解锁原有房间");
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            generator.generateKey();
        }
        SecretKey wrapping = (SecretKey)store.getKey(ALIAS, null);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] key = null;
        try {
            if (wrapped == null) {
                if (directory.exists()) throw new IllegalStateException("缺少原有房间密钥");
                key = new byte[32];
                new SecureRandom().nextBytes(key);
                cipher.init(Cipher.ENCRYPT_MODE, wrapping);
                byte[] sealed = cipher.doFinal(key);
                if (!prefs.edit().putString("iv", Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                        .putString("wrapped", Base64.encodeToString(sealed, Base64.NO_WRAP)).commit())
                    throw new IllegalStateException("无法保存房间密钥");
            } else {
                byte[] iv = Base64.decode(prefs.getString("iv",""), Base64.NO_WRAP);
                cipher.init(Cipher.DECRYPT_MODE, wrapping, new GCMParameterSpec(128, iv));
                key = cipher.doFinal(Base64.decode(wrapped, Base64.NO_WRAP));
            }
            if (!Bridge.configure(directory.getAbsolutePath(), key)) throw new IllegalStateException("无法打开房间存储");
        } finally {
            if (key != null) Arrays.fill(key, (byte)0);
        }
    }
    private RoomStorage() {}
}
