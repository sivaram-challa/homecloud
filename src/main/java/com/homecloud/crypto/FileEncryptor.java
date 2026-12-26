package com.homecloud.crypto;

import com.google.crypto.tink.StreamingAead;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;

/**
 * Streaming authenticated encryption for files at rest, backed by Google
 * Tink's {@link StreamingAead}.
 *
 * The keyset and any rotation state live inside the Tink keyset itself, and
 * each encrypted file carries the information needed to select its key, so no
 * custom envelope header or per-file key id has to be managed here.
 *
 * Streaming is used on both sides: plaintext is never held in memory as a
 * whole, so uploads and downloads use small, constant memory regardless of
 * file size. Tink authenticates every segment, so tampering, truncation, or a
 * wrong key is detected while the file is read back and surfaces as a
 * {@link FileCryptoException}.
 */
@Component
public class FileEncryptor {

    /**
     * No associated data is authenticated in addition to the content. Kept as
     * a single constant so encryption and decryption always agree.
     */
    private static final byte[] ASSOCIATED_DATA = new byte[0];

    private final FileEncryptionKeyProvider keyProvider;

    public FileEncryptor(FileEncryptionKeyProvider keyProvider) {
        this.keyProvider = keyProvider;
    }

    /**
     * Streams {@code plaintext} into {@code ciphertext}, encrypted with the
     * configured keyset. Caller is responsible for opening and closing the
     * underlying streams.
     */
    public void encrypt(
            InputStream plaintext,
            OutputStream ciphertext) throws IOException {

        StreamingAead streamingAead = keyProvider.streamingAead();

        try (OutputStream encryptingOut = streamingAead.newEncryptingStream(
                ciphertext,
                ASSOCIATED_DATA
        )) {
            plaintext.transferTo(encryptingOut);
        } catch (GeneralSecurityException e) {
            throw new FileCryptoException("File encryption failed", e);
        }
    }

    /**
     * Wraps the encrypted {@code ciphertext} in a stream that yields the
     * decrypted plaintext while verifying each segment's authentication tag.
     * Tampering, truncation, or a wrong key raises {@link FileCryptoException}
     * during the read.
     */
    public InputStream decrypt(InputStream ciphertext) throws IOException {

        StreamingAead streamingAead = keyProvider.streamingAead();

        try {
            return streamingAead.newDecryptingStream(
                    ciphertext,
                    ASSOCIATED_DATA
            );
        } catch (GeneralSecurityException e) {
            throw new FileCryptoException("File decryption failed", e);
        }
    }

    /**
     * Convenience for tests and small payloads: reads {@code plaintext}
     * completely, encrypts it, and returns the full ciphertext.
     */
    public byte[] encryptToBytes(InputStream plaintext) throws IOException {

        ByteArrayOutputStream ciphertext = new ByteArrayOutputStream();

        encrypt(plaintext, ciphertext);

        return ciphertext.toByteArray();
    }

    /**
     * Convenience for tests and small payloads: verifies and decrypts an
     * in-memory ciphertext completely.
     */
    public byte[] decryptToBytes(byte[] ciphertext) throws IOException {

        try (InputStream plaintext = decrypt(
                new ByteArrayInputStream(ciphertext)
        )) {
            return plaintext.readAllBytes();
        }
    }
}
