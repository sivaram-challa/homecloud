package com.homecloud.crypto;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FileEncryptorTest {

    private final FileEncryptionKeyProvider keyProvider = TestKeysets.providerFromJson();

    private final FileEncryptor encryptor = new FileEncryptor(keyProvider);

    @Test
    void shouldRoundTripSmallPayload() throws IOException {

        byte[] plaintext = "Top secret homecloud file content".getBytes(StandardCharsets.UTF_8);

        byte[] decrypted = encryptor.decryptToBytes(
                encryptor.encryptToBytes(new ByteArrayInputStream(plaintext))
        );

        assertArrayEquals(plaintext, decrypted);
    }

    @Test
    void shouldRoundTripEmptyPayload() throws IOException {

        byte[] decrypted = encryptor.decryptToBytes(
                encryptor.encryptToBytes(new ByteArrayInputStream(new byte[0]))
        );

        assertEquals(0, decrypted.length);
    }

    @Test
    void shouldRoundTripLargePayloadWithoutLoadingItAtOnce() throws IOException {

        byte[] plaintext = randomBytes(1_000_001); // odd size, larger than the segment size

        byte[] ciphertext = encryptor.encryptToBytes(new ByteArrayInputStream(plaintext));

        try (InputStream decryptedStream = encryptor.decrypt(
                new ByteArrayInputStream(ciphertext)
        )) {
            // Byte-at-a-time reads exercise buffering boundaries.
            byte[] decrypted = new byte[plaintext.length];

            for (int i = 0; i < plaintext.length; i++) {
                int value = decryptedStream.read();
                if (value == -1) {
                    throw new AssertionError("Decrypted stream ended early at " + i);
                }
                decrypted[i] = (byte) value;
            }

            assertEquals(-1, decryptedStream.read());

            assertArrayEquals(plaintext, decrypted);
        }
    }

    @Test
    void shouldReadInVariableSizedChunks() throws IOException {

        byte[] plaintext = randomBytes(100_000);

        byte[] ciphertext = encryptor.encryptToBytes(new ByteArrayInputStream(plaintext));

        try (InputStream decrypted = encryptor.decrypt(
                new ByteArrayInputStream(ciphertext)
        )) {
            java.io.ByteArrayOutputStream collected = new java.io.ByteArrayOutputStream();

            int chunkSize = 1;

            byte[] buffer = new byte[17];

            while (true) {
                int read = decrypted.read(buffer, 0, chunkSize);
                if (read == -1) {
                    break;
                }
                collected.write(buffer, 0, read);
                chunkSize = (chunkSize % 7) + 1;
            }

            assertArrayEquals(plaintext, collected.toByteArray());
        }
    }

    @Test
    void shouldProduceDifferentCiphertextForSamePlaintext() throws IOException {

        byte[] plaintext = "same content".getBytes(StandardCharsets.UTF_8);

        byte[] first = encryptor.encryptToBytes(new ByteArrayInputStream(plaintext));
        byte[] second = encryptor.encryptToBytes(new ByteArrayInputStream(plaintext));

        assertFalse(java.util.Arrays.equals(first, second));

        // Both must still decrypt.
        assertArrayEquals(plaintext, encryptor.decryptToBytes(first));
        assertArrayEquals(plaintext, encryptor.decryptToBytes(second));
    }

    @Test
    void shouldNotExposePlaintextAtTheStartOfTheCiphertext() throws IOException {

        byte[] plaintext = A_LONG_PREDICTABLE_PREFIX;

        byte[] ciphertext = encryptor.encryptToBytes(new ByteArrayInputStream(plaintext));

        // Tink's header precedes the first segment; no leading plaintext may leak.
        byte[] ciphertextSample = java.util.Arrays.copyOf(ciphertext, 24);
        byte[] plaintextSample = java.util.Arrays.copyOf(plaintext, 24);

        assertFalse(
                java.util.Arrays.equals(ciphertextSample, plaintextSample),
                "Ciphertext must not contain the plaintext prefix"
        );
    }

    @Test
    void shouldRejectCiphertextCorruptedInBody() throws IOException {

        byte[] ciphertext = encryptor.encryptToBytes(
                new ByteArrayInputStream(A_LONG_PREDICTABLE_PREFIX)
        );

        // Flip one byte inside the final segment/body.
        ciphertext[ciphertext.length - 5] ^= 0x01;

        assertThrows(
                IOException.class,
                () -> encryptor.decryptToBytes(ciphertext)
        );
    }

    @Test
    void shouldRejectCiphertextCorruptedInAnEarlySegment() throws IOException {

        // Large enough to span multiple 4 KB segments.
        byte[] plaintext = randomBytes(50_000);

        byte[] ciphertext = encryptor.encryptToBytes(new ByteArrayInputStream(plaintext));

        // Flip a byte well inside the first segment, after the Tink header.
        ciphertext[60] ^= 0x01;

        assertThrows(
                IOException.class,
                () -> encryptor.decryptToBytes(ciphertext)
        );
    }

    @Test
    void shouldRejectTruncatedCiphertext() throws IOException {

        byte[] ciphertext = encryptor.encryptToBytes(
                new ByteArrayInputStream(A_LONG_PREDICTABLE_PREFIX)
        );

        byte[] truncated = java.util.Arrays.copyOf(ciphertext, ciphertext.length - 5);

        assertThrows(
                IOException.class,
                () -> encryptor.decryptToBytes(truncated)
        );
    }

    @Test
    void shouldSupportConcurrentEncryptAndDecrypt() throws Exception {

        int threads = 8;
        int perThread = 10;

        java.util.concurrent.ExecutorService pool =
                java.util.concurrent.Executors.newFixedThreadPool(threads);

        try {
            java.util.List<java.util.concurrent.Future<?>> futures =
                    new java.util.ArrayList<>();

            for (int t = 0; t < threads; t++) {
                futures.add(pool.submit(() -> {
                    for (int i = 0; i < perThread; i++) {
                        byte[] plaintext = randomBytes(10_000);
                        byte[] ciphertext = encryptor.encryptToBytes(
                                new ByteArrayInputStream(plaintext)
                        );
                        assertArrayEquals(plaintext, encryptor.decryptToBytes(ciphertext));
                    }
                    return null;
                }));
            }

            for (java.util.concurrent.Future<?> future : futures) {
                future.get();
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void shouldKeepDecryptingOldFilesAfterManualKeysetRotation() throws IOException {

        String originalKeyset = TestKeysets.newJsonKeyset();
        FileEncryptor beforeRotation = new FileEncryptor(
                new FileEncryptionKeyProvider(new EncryptionProperties(originalKeyset))
        );

        byte[] oldPlaintext = "encrypted before rotation".getBytes(StandardCharsets.UTF_8);
        byte[] oldCiphertext = beforeRotation.encryptToBytes(
                new ByteArrayInputStream(oldPlaintext)
        );

        String rotatedKeyset = TestKeysets.rotatedJsonKeyset(originalKeyset);
        FileEncryptor afterRotation = new FileEncryptor(
                new FileEncryptionKeyProvider(new EncryptionProperties(rotatedKeyset))
        );

        // Files written before rotation still decrypt with the rotated keyset.
        assertArrayEquals(oldPlaintext, afterRotation.decryptToBytes(oldCiphertext));

        // New files encrypt with the new primary key and decrypt cleanly.
        byte[] newPlaintext = "encrypted after rotation".getBytes(StandardCharsets.UTF_8);
        byte[] newCiphertext = afterRotation.encryptToBytes(
                new ByteArrayInputStream(newPlaintext)
        );

        assertArrayEquals(newPlaintext, afterRotation.decryptToBytes(newCiphertext));

        // The pre-rotation keyset does not know the new key.
        assertThrows(
                IOException.class,
                () -> beforeRotation.decryptToBytes(newCiphertext)
        );
    }

    @Test
    void shouldRejectCiphertextDecryptedWithDifferentKeyset() throws IOException {

        byte[] ciphertext = encryptor.encryptToBytes(
                new ByteArrayInputStream(A_LONG_PREDICTABLE_PREFIX)
        );

        FileEncryptor otherEncryptor = new FileEncryptor(TestKeysets.providerFromJson());

        assertThrows(
                IOException.class,
                () -> otherEncryptor.decryptToBytes(ciphertext)
        );
    }

    @Test
    void shouldRejectPlaintextWithoutCiphertextHeader() throws IOException {

        // A non-Tink payload cannot be authenticated; reading it must not
        // silently yield content, it must fail.
        assertThrows(
                IOException.class,
                () -> {
                    try (InputStream in = encryptor.decrypt(
                            new ByteArrayInputStream(A_LONG_PREDICTABLE_PREFIX))) {
                        in.readAllBytes();
                    }
                }
        );
    }

    @Test
    void plaintextLengthIsPreservedThroughStreaming() throws IOException {

        byte[] plaintext = randomBytes(65_000);

        byte[] ciphertext = encryptor.encryptToBytes(
                new ByteArrayInputStream(plaintext)
        );

        try (InputStream decrypted = encryptor.decrypt(
                new ByteArrayInputStream(ciphertext)
        )) {
            assertEquals(plaintext.length, decrypted.readAllBytes().length);
        }
    }

    @Test
    void encryptAlwaysProducesCiphertextEvenForEmptyFiles() throws IOException {

        byte[] ciphertext = encryptor.encryptToBytes(
                new ByteArrayInputStream(new byte[0])
        );

        assertNotNull(ciphertext);
        assertTrue(ciphertext.length > 0);
    }

    private static byte[] randomBytes(int length) {

        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);

        return bytes;
    }

    private static final byte[] A_LONG_PREDICTABLE_PREFIX =
            "ThisIsAPredictablePlaintextBlockUsedToDetectLeakage01010101".getBytes(StandardCharsets.UTF_8);
}
