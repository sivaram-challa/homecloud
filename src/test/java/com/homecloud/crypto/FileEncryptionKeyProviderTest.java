package com.homecloud.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FileEncryptionKeyProviderTest {

    @TempDir
    Path tempDir;

    @Test
    void shouldLoadKeysetFromJsonPayload() {

        FileEncryptionKeyProvider provider = new FileEncryptionKeyProvider(
                new EncryptionProperties(TestKeysets.newJsonKeyset())
        );

        assertNotNull(provider.streamingAead());
        assertNotNull(provider.keysetFingerprint());
    }

    @Test
    void shouldLoadKeysetFromBase64Payload() {

        FileEncryptionKeyProvider provider = new FileEncryptionKeyProvider(
                new EncryptionProperties(TestKeysets.newBase64Keyset())
        );

        assertNotNull(provider.streamingAead());
    }

    @Test
    void shouldLoadKeysetFromFile() throws IOException {

        Path keysetFile = tempDir.resolve("keyset.json");
        Files.writeString(keysetFile, TestKeysets.newJsonKeyset(), StandardCharsets.UTF_8);

        FileEncryptionKeyProvider provider = new FileEncryptionKeyProvider(
                new EncryptionProperties(keysetFile.toString())
        );

        assertNotNull(provider.streamingAead());
    }

    @Test
    void fingerprintShouldBeStableAndMatchAcrossDeliveryModes() {

        String json = TestKeysets.newJsonKeyset();
        String base64 = java.util.Base64.getEncoder()
                .encodeToString(json.getBytes(StandardCharsets.UTF_8));

        FileEncryptionKeyProvider fromJson = new FileEncryptionKeyProvider(
                new EncryptionProperties(json)
        );
        FileEncryptionKeyProvider fromBase64 = new FileEncryptionKeyProvider(
                new EncryptionProperties(base64)
        );

        assertEquals(fromJson.keysetFingerprint(), fromBase64.keysetFingerprint());
        assertNotEquals(json, fromJson.keysetFingerprint());
    }

    @Test
    void differentKeysetsShouldHaveDifferentFingerprints() {

        String first = new FileEncryptionKeyProvider(
                new EncryptionProperties(TestKeysets.newJsonKeyset())
        ).keysetFingerprint();

        String second = new FileEncryptionKeyProvider(
                new EncryptionProperties(TestKeysets.newJsonKeyset())
        ).keysetFingerprint();

        assertNotEquals(first, second);
    }

    @Test
    void shouldLoadKeysetFromFileWithTrailingNewline() throws IOException {

        Path keysetFile = tempDir.resolve("keyset-newline.json");
        Files.writeString(
                keysetFile,
                TestKeysets.newJsonKeyset() + System.lineSeparator(),
                StandardCharsets.UTF_8
        );

        FileEncryptionKeyProvider provider = new FileEncryptionKeyProvider(
                new EncryptionProperties(keysetFile.toString())
        );

        assertNotNull(provider.streamingAead());
    }

    @Test
    void shouldFailFastWithoutKeyset() {

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> new FileEncryptionKeyProvider(new EncryptionProperties(null))
        );

        assertTrue(exception.getMessage().contains("FILE_ENCRYPTION_KEYSET"));
    }

    @Test
    void shouldFailFastOnBlankKeyset() {

        assertThrows(
                IllegalStateException.class,
                () -> new FileEncryptionKeyProvider(new EncryptionProperties("  "))
        );
    }

    @Test
    void shouldFailFastWhenKeysetIsNeitherFileNorBase64() {

        IllegalStateException exception = assertThrows(
                IllegalStateException.class,
                () -> new FileEncryptionKeyProvider(
                        new EncryptionProperties("not a file and not base64!!")
                )
        );

        assertTrue(exception.getMessage().toLowerCase().contains("base64"));
    }

    @Test
    void shouldFailFastOnMalformedJsonKeyset() {

        String garbage = java.util.Base64.getEncoder()
                .encodeToString("{not-a-keyset}".getBytes(StandardCharsets.UTF_8));

        assertThrows(
                IllegalStateException.class,
                () -> new FileEncryptionKeyProvider(new EncryptionProperties(garbage))
        );
    }

    @Test
    void shouldFailFastOnUnreadableKeysetFile() {

        // Path-like value that does not exist and is not valid Base64.
        assertThrows(
                IllegalStateException.class,
                () -> new FileEncryptionKeyProvider(
                        new EncryptionProperties(tempDir.resolve("missing.json").toString())
                )
        );
    }

    @Test
    void shouldAcceptDescriptiveFilePaths() throws IOException {

        Path dir = Files.createDirectories(tempDir.resolve("cfg"));
        Path keysetFile = dir.resolve("keyset.json");
        Files.writeString(keysetFile, TestKeysets.newJsonKeyset(), StandardCharsets.UTF_8);

        assertDoesNotThrow(
                () -> new FileEncryptionKeyProvider(new EncryptionProperties(keysetFile.toString()))
        );
    }
}
