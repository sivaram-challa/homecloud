package com.homecloud.crypto;

import org.springframework.core.io.AbstractResource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;

/**
 * A Spring {@link org.springframework.core.io.Resource} over an encrypted
 * stored file. Every {@link #getInputStream()} call re-opens the stored
 * ciphertext and streams it through {@link FileEncryptor#decrypt}, so callers
 * (the download endpoint) transparently receive the original plaintext.
 *
 * The stored ciphertext never leaves the storage layer in these streams; the
 * plaintext exists only in flight, in small buffers, on the way to the HTTP
 * response.
 */
public class DecryptingFileResource extends AbstractResource {

    private final Path encryptedFile;

    private final FileEncryptor fileEncryptor;

    private final long plaintextLength;

    public DecryptingFileResource(
            Path encryptedFile,
            FileEncryptor fileEncryptor,
            long plaintextLength) {

        this.encryptedFile = encryptedFile;
        this.fileEncryptor = fileEncryptor;
        this.plaintextLength = plaintextLength;
    }

    @Override
    public InputStream getInputStream() throws IOException {

        InputStream ciphertext = Files.newInputStream(encryptedFile);

        try {
            return fileEncryptor.decrypt(ciphertext);

        } catch (FileCryptoException e) {

            releaseQuietly(ciphertext, e);
            throw e;

        } catch (IOException e) {

            releaseQuietly(ciphertext, e);
            throw e;
        }
    }

    private void releaseQuietly(
            InputStream stream,
            Throwable primary) {

        try {
            stream.close();
        } catch (IOException suppressed) {
            primary.addSuppressed(suppressed);
        }
    }

    @Override
    public boolean exists() {
        return Files.isRegularFile(encryptedFile);
    }

    @Override
    public long contentLength() {
        return plaintextLength;
    }

    @Override
    public long lastModified() throws IOException {

        FileTime lastModified = Files.getLastModifiedTime(encryptedFile);

        return lastModified.toMillis();
    }

    @Override
    public String getFilename() {
        return encryptedFile.getFileName().toString();
    }

    @Override
    public String getDescription() {
        return "Encrypted stored file [" + encryptedFile.getFileName() + "]";
    }
}
