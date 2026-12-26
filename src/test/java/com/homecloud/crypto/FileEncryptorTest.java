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
