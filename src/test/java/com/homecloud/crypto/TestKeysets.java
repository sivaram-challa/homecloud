package com.homecloud.crypto;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.streamingaead.StreamingAeadConfig;
import com.google.crypto.tink.streamingaead.StreamingAeadKeyTemplates;

import java.util.Base64;

/**
 * Test helpers that mint throwaway Tink keysets so no key material is ever
 * committed to the repository.
 */
public final class TestKeysets {

    static {
        try {
            StreamingAeadConfig.register();
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private TestKeysets() {
    }

    /**
     * A fresh JSON keyset using the AES-256-GCM-HKDF 4KB streaming template.
     */
    public static String newJsonKeyset() {
        try {
            KeysetHandle handle = KeysetHandle.generateNew(
                    StreamingAeadKeyTemplates.AES256_GCM_HKDF_4KB
            );

            return TinkJsonProtoKeysetFormat.serializeKeyset(
                    handle,
                    InsecureSecretKeyAccess.get()
            );
        } catch (Exception e) {
            throw new IllegalStateException("Failed to mint a test keyset", e);
        }
    }

    /**
     * The same keyset encoded as Base64, matching the Base64 delivery mode.
     */
    public static String newBase64Keyset() {
        return Base64.getEncoder().encodeToString(
                newJsonKeyset().getBytes(java.nio.charset.StandardCharsets.UTF_8)
        );
    }

    public static FileEncryptionKeyProvider providerFromJson() {
        return new FileEncryptionKeyProvider(
                new EncryptionProperties(newJsonKeyset())
        );
    }

    /**
     * Adds a fresh primary key to an existing keyset (manual rotation): the
     * returned keyset encrypts new data with the new key while retaining the
     * previous key so existing ciphertext still decrypts.
     */
    public static String rotatedJsonKeyset(String existingJsonKeyset) {
        try {
            KeysetHandle existing = TinkJsonProtoKeysetFormat.parseKeyset(
                    existingJsonKeyset,
                    InsecureSecretKeyAccess.get()
            );

            KeysetHandle rotated = com.google.crypto.tink.KeysetManager
                    .withKeysetHandle(existing)
                    .rotate(StreamingAeadKeyTemplates.AES256_GCM_HKDF_4KB)
                    .getKeysetHandle();

            return TinkJsonProtoKeysetFormat.serializeKeyset(
                    rotated,
                    InsecureSecretKeyAccess.get()
            );
        } catch (Exception e) {
            throw new IllegalStateException("Failed to rotate a test keyset", e);
        }
    }
}
