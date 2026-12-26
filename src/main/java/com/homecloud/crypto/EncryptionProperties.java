package com.homecloud.crypto;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration for file encryption at rest.
 *
 * A single Google Tink keyset is supplied, either as a path to a JSON keyset
 * file or as a Base64-encoded JSON keyset payload (see
 * {@link FileEncryptionKeyProvider}). The keyset holds all key material and is
 * never stored together with the encrypted file data or in the database.
 *
 * Example configuration:
 * <pre>
 * # Keyset as a file path
 * homecloud.encryption.keyset=/etc/homecloud/keyset.json
 *
 * # ...or as a Base64-encoded JSON payload
 * homecloud.encryption.keyset=eyJrZXlJbmZv...</pre>
 */
@ConfigurationProperties(prefix = "homecloud.encryption")
public record EncryptionProperties(String keyset) {
}
