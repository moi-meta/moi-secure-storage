package org.moi.vault;

import android.app.Activity;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.UserNotAuthenticatedException;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyStore;
import java.security.UnrecoverableKeyException;
import java.util.Arrays;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public final class SecretStore {
    private static final int MISSING = -1, LOCKED = -2, INVALID = -4, UNAVAILABLE = -5;
    private static final String PROVIDER = "AndroidKeyStore";
    private static final int LIMIT = 2048;

    private static SecretKey create(String alias) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER);
        generator.init(new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256).build());
        return generator.generateKey();
    }

    // One writer in this process. No UI, external storage or backup copies.
    public static synchronized int access(Activity activity, int op, String name,
                                          ByteBuffer data, int length) {
        byte[] plain = null;
        try {
            if (android.os.Build.VERSION.SDK_INT < 23) return UNAVAILABLE;
            File directory = activity.getNoBackupFilesDir();
            if (directory == null) return UNAVAILABLE;
            String alias = name.replace('/', '!') + "!v1";
            AtomicFile file = new AtomicFile(new File(directory, alias));
            boolean exists = file.getBaseFile().exists() ||
                new File(directory, alias + ".bak").exists();
            KeyStore store = KeyStore.getInstance(PROVIDER);
            store.load(null);
            boolean keyed = store.containsAlias(alias);
            if (op == 2) {
                if (keyed) store.deleteEntry(alias);
                file.delete();
                if (file.getBaseFile().exists() || new File(directory, alias + ".bak").exists())
                    return UNAVAILABLE;
                return exists || keyed ? 0 : MISSING;
            }
            if (!exists && op == 1) return MISSING;
            if (exists && !keyed) return INVALID;
            SecretKey key = keyed ? (SecretKey)store.getKey(alias, null) : create(alias);
            if (key == null) return INVALID;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            byte[] context = name.getBytes(StandardCharsets.US_ASCII);
            if (op == 0) {
                cipher.init(Cipher.ENCRYPT_MODE, key);
                cipher.updateAAD(context);
                byte[] nonce = cipher.getIV();
                if (nonce.length != 12) return UNAVAILABLE;
                plain = new byte[length];
                data.get(plain);
                byte[] encrypted = cipher.doFinal(plain);
                FileOutputStream out = file.startWrite();
                try {
                    out.write(1);
                    out.write(nonce);
                    out.write(encrypted);
                    file.finishWrite(out);
                } catch (Exception e) {
                    file.failWrite(out);
                    throw e;
                }
                // AtomicFile.finishWrite may only log a failed rename.
                byte[] saved = file.readFully();
                return saved.length == 13 + encrypted.length && saved[0] == 1 &&
                    Arrays.equals(nonce, Arrays.copyOfRange(saved, 1, 13)) &&
                    Arrays.equals(encrypted, Arrays.copyOfRange(saved, 13, saved.length))
                    ? 0 : UNAVAILABLE;
            }
            byte[] stored;
            try (java.io.FileInputStream in = file.openRead()) {
                long n = in.getChannel().size();
                if (n <= 29 || n > LIMIT + 29) return INVALID;
                stored = new byte[(int)n];
                new java.io.DataInputStream(in).readFully(stored);
            }
            if (stored[0] != 1) return INVALID;
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, stored, 1, 12));
            cipher.updateAAD(context);
            plain = cipher.doFinal(stored, 13, stored.length - 13);
            if (plain.length < 1 || plain.length > LIMIT) return INVALID;
            data.put(plain);
            return plain.length;
        } catch (UserNotAuthenticatedException | SecurityException e) {
            return LOCKED;
        } catch (InvalidKeyException | UnrecoverableKeyException | BadPaddingException e) {
            return INVALID;
        } catch (Exception e) {
            return UNAVAILABLE;
        } finally {
            if (plain != null) Arrays.fill(plain, (byte)0);
        }
    }
}
