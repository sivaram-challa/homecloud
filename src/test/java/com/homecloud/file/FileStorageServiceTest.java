package com.homecloud.file;

import com.homecloud.config.StorageProperties;
import com.homecloud.crypto.DecryptingFileResource;
import com.homecloud.crypto.FileEncryptor;
import com.homecloud.crypto.FileEncryptionKeyProvider;
import com.homecloud.crypto.EncryptionProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.web.multipart.MultipartFile;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class FileStorageServiceTest {

    @TempDir
    Path tempStorageRoot;

    private FileEncryptor fileEncryptor;

    private FileStorageService storageService;

    private static final byte[] PLAINTEXT =
            """
            Absolutely private content that must never land unencrypted.
            """
                    .getBytes(StandardCharsets.UTF_8);

    @BeforeEach
    void setUp() {

        FileEncryptionKeyProvider keyProvider = new FileEncryptionKeyProvider(
                new EncryptionProperties(com.homecloud.crypto.TestKeysets.newJsonKeyset())
        );

        fileEncryptor = new FileEncryptor(keyProvider);

        storageService = new FileStorageService(
                new StorageProperties(tempStorageRoot.toString()),
                fileEncryptor
        );
    }

    @Test
    void shouldStoreFileEncryptedAtRest() throws IOException {

        MultipartFile upload = uploadOf(PLAINTEXT);

        StoredFile storedFile = storageService.store(upload, 42L);

        Path stored = tempStorageRoot.resolve(storedFile.storagePath());

        assertTrue(Files.isRegularFile(stored));

        byte[] bytesOnDisk = Files.readAllBytes(stored);

        // The file must not start with the plaintext content.
        byte[] plaintextSample = java.util.Arrays.copyOf(
                PLAINTEXT,
                Math.min(PLAINTEXT.length, 24)
        );

        byte[] diskSample = java.util.Arrays.copyOf(bytesOnDisk, plaintextSample.length);

        assertFalse(
                java.util.Arrays.equals(diskSample, plaintextSample),
                "Encrypted file must not start with the plaintext content"
        );
    }

    @Test
    void shouldDecryptTransparentlyOnLoad() throws IOException {

        MultipartFile upload = uploadOf(PLAINTEXT);

        StoredFile storedFile = storageService.store(upload, 42L);

        Resource resource = storageService.load(
                storedFile.storagePath(), true, PLAINTEXT.length
        );

        assertInstanceOf(DecryptingFileResource.class, resource);

        try (InputStream in = resource.getInputStream()) {
            assertArrayEquals(PLAINTEXT, in.readAllBytes());
        }
    }

    @Test
    void encryptedResourceShouldReportPlaintextLength() throws IOException {

        MultipartFile upload = uploadOf(PLAINTEXT);

        StoredFile storedFile = storageService.store(upload, 42L);

        Resource resource = storageService.load(
                storedFile.storagePath(), true, PLAINTEXT.length
        );

        assertEquals(PLAINTEXT.length, resource.contentLength());
    }

    @Test
    void shouldRoundTripEmptyFile() throws IOException {

        MultipartFile upload = uploadOf(new byte[0]);

        StoredFile storedFile = storageService.store(upload, 42L);

        Resource resource = storageService.load(storedFile.storagePath(), true, 0L);

        try (InputStream in = resource.getInputStream()) {
            assertEquals(0, in.readAllBytes().length);
        }
        assertEquals(0L, resource.contentLength());
    }

    @Test
    void shouldRoundTripLargeMultiSegmentFile() throws IOException {

        byte[] largePlaintext = randomBytes(200_000);

        MultipartFile upload = uploadOf(largePlaintext);

        StoredFile storedFile = storageService.store(upload, 42L);

        // Stored bytes must differ from plaintext.
        byte[] onDisk = Files.readAllBytes(
                tempStorageRoot.resolve(storedFile.storagePath())
        );
        assertFalse(java.util.Arrays.equals(largePlaintext, onDisk));

        Resource resource = storageService.load(
                storedFile.storagePath(), true, largePlaintext.length
        );

        assertEquals(largePlaintext.length, resource.contentLength());

        try (InputStream in = resource.getInputStream()) {
            assertArrayEquals(largePlaintext, in.readAllBytes());
        }
    }

    @Test
    void shouldFailWhenStoredFileIsTamperedOnDisk() throws IOException {

        MultipartFile upload = uploadOf(PLAINTEXT);

        StoredFile storedFile = storageService.store(upload, 42L);

        Path stored = tempStorageRoot.resolve(storedFile.storagePath());
        byte[] bytes = Files.readAllBytes(stored);
        bytes[bytes.length - 5] ^= 0x01;
        Files.write(stored, bytes);

        Resource resource = storageService.load(
                storedFile.storagePath(), true, PLAINTEXT.length
        );

        assertThrows(
                IOException.class,
                () -> {
                    try (InputStream in = resource.getInputStream()) {
                        in.readAllBytes();
                    }
                }
        );
    }

    @Test
    void shouldPassLegacyFilesThroughWithoutDecryption() throws IOException {

        // Simulate a file stored before encryption existed.
        Path legacy = tempStorageRoot.resolve("42/legacy-plaintext");
        Files.createDirectories(legacy.getParent());
        Files.write(legacy, PLAINTEXT);

        Resource resource = storageService.load("42/legacy-plaintext", false, PLAINTEXT.length);

        assertInstanceOf(FileSystemResource.class, resource);

        try (InputStream in = resource.getInputStream()) {
            assertArrayEquals(PLAINTEXT, in.readAllBytes());
        }
    }

    @Test
    void shouldRefuseToDecryptPlaintextFile() throws IOException {

        // Legacy content loaded through the encrypted path is a data error.
        Path legacy = tempStorageRoot.resolve("42/wrong-flag");
        Files.createDirectories(legacy.getParent());
        Files.write(legacy, PLAINTEXT);

        Resource resource = storageService.load("42/wrong-flag", true, PLAINTEXT.length);

        // Legacy plaintext is not a valid Tink ciphertext: reading it as an
        // encrypted file must fail rather than silently return content.
        assertThrows(
                IOException.class,
                () -> {
                    try (InputStream in = resource.getInputStream()) {
                        in.readAllBytes();
                    }
                }
        );
    }

    @Test
    void shouldCreatePerUserDirectories() {

        MultipartFile upload = uploadOf(PLAINTEXT);

        StoredFile storedFile = storageService.store(upload, 99L);

        assertTrue(storedFile.storagePath().startsWith("99/"));
    }

    @Test
    void shouldLeaveNoTemporaryFilesAfterStore() throws IOException {

        MultipartFile upload = uploadOf(PLAINTEXT);

        StoredFile storedFile = storageService.store(upload, 7L);

        Path folder = tempStorageRoot.resolve("7");

        try (var entries = Files.list(folder)) {

            var names = entries
                    .map(entry -> entry.getFileName().toString())
                    .toList();

            assertEquals(
                    1,
                    names.stream().filter(name -> !name.endsWith(".part")).count(),
                    "Exactly one stored file should exist: " + names
            );

            assertEquals(
                    0,
                    names.stream().filter(name -> name.endsWith(".part")).count(),
                    "Temporary upload files must not survive a completed upload: " + names
            );
        }

        assertFalse(
                tempStorageRoot.resolve(storedFile.storagePath())
                        .getFileName().toString().endsWith(".part")
        );
    }

    @Test
    void shouldCleanUpTemporaryFileWhenUploadStreamFails() throws IOException {

        MultipartFile upload = mock(MultipartFile.class);

        when(upload.getInputStream())
                .thenThrow(new IOException("boom"));

        assertThrows(
                RuntimeException.class,
                () -> storageService.store(upload, 8L)
        );

        // The upload never reached the disk; nothing must be left behind.
        Path folder = tempStorageRoot.resolve("8");

        if (Files.exists(folder)) {
            try (var entries = Files.list(folder)) {
                assertEquals(
                        0,
                        entries.count(),
                        "No files must survive a failed upload"
                );
            }
        }
    }

    @Test
    void shouldCleanUpTemporaryFileWhenCipherFailsMidway() throws IOException {

        byte[] longContent = randomBytes(4096);

        InputStream failingAfterSomeBytes = new InputStream() {

            private long served = 0;

            @Override
            public int read(byte[] buffer, int offset, int length) throws IOException {

                if (served >= longContent.length) {
                    throw new IOException("disk vanished mid-upload");
                }

                int n = (int) Math.min(
                        Math.min(length, 1024),
                        longContent.length - served
                );

                System.arraycopy(
                        longContent,
                        (int) served,
                        buffer,
                        offset,
                        n
                );
                served += n;
                return n;
            }

            @Override
            public int read() throws IOException {
                byte[] one = new byte[1];
                int n = read(one, 0, 1);
                return n == -1 ? -1 : (one[0] & 0xFF);
            }
        };

        MultipartFile upload = mock(MultipartFile.class);
        when(upload.getInputStream()).thenReturn(failingAfterSomeBytes);

        assertThrows(
                RuntimeException.class,
                () -> storageService.store(upload, 9L)
        );

        Path folder = tempStorageRoot.resolve("9");

        if (Files.exists(folder)) {
            try (var entries = Files.list(folder)) {
                assertEquals(
                        0,
                        entries.filter(
                                entry -> entry.getFileName().toString().endsWith(".part")
                        ).count()
                );
            }
        }
    }

    @Test
    void shouldDeleteStoredContent() throws IOException {

        MultipartFile upload = uploadOf(PLAINTEXT);

        StoredFile storedFile = storageService.store(upload, 13L);

        Path stored = tempStorageRoot.resolve(storedFile.storagePath());

        assertTrue(Files.exists(stored));

        storageService.delete(storedFile.storagePath());

        assertFalse(Files.exists(stored));
    }

    @Test
    void shouldRejectPathTraversal() throws IOException {

        // Place something one level above the storage root.
        Path outside = tempStorageRoot.getParent().resolve("secret-outside.txt");
        Files.writeString(outside, "top secret");

        assertThrows(
                SecurityException.class,
                () -> storageService.load("../" + outside.getFileName(), false, 0)
        );

        Files.deleteIfExists(outside);
    }

    @Test
    void shouldLoadMissingFileAsNotFound() throws IOException {

        String missingKey = "42/" + UUID.randomUUID();

        assertThrows(
                RuntimeException.class,
                () -> storageService.load(missingKey, false, 0)
        );
    }

    private MultipartFile uploadOf(byte[] content) {

        MultipartFile upload = mock(MultipartFile.class);

        try {
            when(upload.getInputStream())
                    .thenReturn(new ByteArrayInputStream(content));
        } catch (IOException e) {
            throw new RuntimeException(e);
        }

        return upload;
    }

    private static byte[] randomBytes(int length) {

        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);

        return bytes;
    }
}
