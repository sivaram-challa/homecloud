package com.homecloud.crypto;

import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.StreamingAead;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.streamingaead.StreamingAeadConfig;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * Loads a single Google Tink keyset at startup and exposes the
 * {@link StreamingAead} primitive used to encrypt and decrypt stored files.
 *
 * Security notes:
 *
 *
 * The keyset (the complete collection of key material) arrives through Spring
 * configuration as either a path to a JSON keyset file or a Base64-encoded
 * JSON payload; it is never written to disk by this application and never
 * persisted into the database. It is kept strictly separate from the encrypted
 * payloads, which live under the storage root. The keyset must be backed up:
 * losing it makes every file encrypted under it unrecoverable.
 *
 *
 * The application fails fast at startup when no keyset is configured or when
 * it cannot be read or parsed, so a misconfiguration can never silently result
 * in plaintext being written to disk.
 */
@Component
public class FileEncryptionKeyProvider {

    private final StreamingAead streamingAead;

    private final String keysetFingerprint;

    public FileEncryptionKeyProvider(EncryptionProperties properties) {

        try {
            StreamingAeadConfig.register();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(
                    "Failed to initialise Google Tink streaming AEAD", e
            );
        }

        String keysetLocation = properties.keyset();

        if (keysetLocation == null || keysetLocation.isBlank()) {
            throw new IllegalStateException(
                    "No file encryption keyset is configured. Set 'FILE_ENCRYPTION_KEYSET' to a "
                            +
                            "path to a JSON Tink keyset file, or to a Base64-encoded JSON keyset."
            );
        }

        String jsonKeyset = readKeyset(keysetLocation.trim());

        try {
            KeysetHandle keysetHandle = TinkJsonProtoKeysetFormat.parseKeyset(
                    jsonKeyset,
                    com.google.crypto.tink.InsecureSecretKeyAccess.get()
            );

            this.streamingAead = keysetHandle.getPrimitive(StreamingAead.class);

            // Fingerprint the normalized keyset so the delivery mode (raw
            // JSON, Base64, or file path) never changes the fingerprint.
            this.keysetFingerprint = fingerprintOf(
                    TinkJsonProtoKeysetFormat.serializeKeyset(
                            keysetHandle,
                            com.google.crypto.tink.InsecureSecretKeyAccess.get()
                    )
            );

        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(
                    "The configured file encryption keyset is not a valid Tink keyset", e
            );
        }
    }

    /**
     * The streaming AEAD primitive used to encrypt new files and decrypt
     * stored ones. Safe to share across threads.
     */
    public StreamingAead streamingAead() {
        return streamingAead;
    }

    /**
     * A short, non-reversible fingerprint of the loaded keyset, for logging
     * and diagnosing deployment issues without exposing key material.
     */
    public String keysetFingerprint() {
        return keysetFingerprint;
    }

    /**
     * Resolves the configured keyset into its JSON form. The value is treated
     * as a file path when it names an existing regular file; otherwise it is
     * decoded as a Base64-encoded JSON payload.
     */
    private String readKeyset(String keysetLocation) {

        // A value that is already JSON is used verbatim; a JSON keyset can
        // never be a valid filesystem path or Base64 string.
        if (keysetLocation.startsWith("{")) {
            return keysetLocation;
        }

        Path asPath = toPathOrNull(keysetLocation);

        try {
            if (asPath != null && Files.isRegularFile(asPath)) {
                return Files.readString(asPath, StandardCharsets.UTF_8);
            }
        } catch (IOException e) {
            throw new IllegalStateException(
                    "Failed to read the file encryption keyset from '" + keysetLocation + "'", e
            );
        }

        try {
            return new String(
                    Base64.getDecoder().decode(keysetLocation),
                    StandardCharsets.UTF_8
            );
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(
                    "The file encryption keyset is neither an existing file nor valid Base64", e
            );
        }
    }

    private static Path toPathOrNull(String value) {

        try {
            return Paths.get(value);
        } catch (RuntimeException e) {
            // Not a syntactically valid path on this platform; treat it as data.
            return null;
        }
    }

    private static String fingerprintOf(String jsonKeyset) {

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(jsonKeyset.getBytes(StandardCharsets.UTF_8));

            StringBuilder fingerprint = new StringBuilder();

            for (int i = 0; i < 8; i++) {
                fingerprint.append(
                        String.format("%02x", hash[i])
                );
            }

            return fingerprint.toString();

        } catch (NoSuchAlgorithmException e) {
            throw new FileCryptoException("SHA-256 is not available", e);
        }
    }
}
