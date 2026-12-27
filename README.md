# HomeCloud Backend

HomeCloud is a private file storage project you can run on your own computer or server. It is similar to having your own personal cloud drive: people can sign in, upload files, organize them into folders, and retrieve them later.

This repository contains HomeCloud's backend service—the part that handles accounts, files, and storage records. It uses PostgreSQL for application data and a local disk folder for file contents. You can run the service locally with Java 21, PostgreSQL, and the included Maven wrapper.

## Technology

- Java 21 and Spring Boot
- Spring Security with JWT bearer-token authentication
- PostgreSQL, Spring Data JPA, and Liquibase
- Maven

## Configuration

The backend reads these environment variables at startup:

| Variable | Purpose |
|---|---|
| `DB_URL` | JDBC URL for the PostgreSQL database |
| `DB_USERNAME` | PostgreSQL account name |
| `DB_PASSWORD` | PostgreSQL password |
| `JWT_SECRET` | Private signing secret for authentication tokens |
| `STORAGE_ROOT` | Root directory for uploaded file data; defaults to `/homecloud-storage` |
| `FILE_ENCRYPTION_KEYSET` | Google Tink keyset used to encrypt files at rest (required): either a path to a JSON keyset file, or a Base64-encoded JSON keyset payload |

The database must be running and reachable before the backend starts. Liquibase applies the database schema during startup. Keep the storage directory persistent and back it up along with PostgreSQL; the database stores file metadata while file contents live on disk.

Do not commit local environment files or real credentials. Keep `JWT_SECRET` and the file encryption keyset private and stable across restarts.

## Run locally with Maven

Install Java 21 and have a PostgreSQL database available. Set the required environment variables for your database and local storage directory, then run from this repository root.

PowerShell:

```powershell
$env:DB_URL = "jdbc:postgresql://localhost:5432/homecloud"
$env:DB_USERNAME = "postgres"
$env:DB_PASSWORD = "<your-local-database-password>"
$env:JWT_SECRET = "<your-generated-secret>"
$env:FILE_ENCRYPTION_KEYSET = "$PWD\keyset.json"
$env:STORAGE_ROOT = "$PWD\homecloud-storage"
.\mvnw.cmd spring-boot:run
```

Bash:

```bash
export DB_URL='jdbc:postgresql://localhost:5432/homecloud'
export DB_USERNAME='postgres'
export DB_PASSWORD='<your-local-database-password>'
export JWT_SECRET='<your-generated-secret>'
export FILE_ENCRYPTION_KEYSET="$PWD/keyset.json"
export STORAGE_ROOT="$PWD/homecloud-storage"
./mvnw spring-boot:run
```

Replace the angle-bracketed values before running. The application uses port `8080` by default. The `dev` Spring profile has a developer-specific database and storage configuration; review `src/main/resources/application-dev.properties` before using that profile on another machine.

## API overview

Unless noted, endpoints require an `Authorization: Bearer <token>` header.

| Route | Purpose |
|---|---|
| `POST /users` | Register a user |
| `POST /auth/login` | Authenticate and return a token |
| `GET /auth/me` | Return the authenticated username |
| `POST /auth/logout` | Revoke the presented token |
| `/files` | List, upload, inspect, download, rename, move, or trash files |
| `/files/trash` | List trashed files; restore or permanently delete them |
| `/folders` | List, create, rename, move, trash, restore, or permanently delete folders |
| `GET /storage` | Return storage usage and the user's quota |

For exact HTTP methods and parameters, see the controllers under `src/main/java/com/homecloud`.

## Authentication and file behavior

- Authentication is stateless and uses bearer tokens. Passwords are hashed with Argon2.
- User registration and login are public. Other application endpoints require authentication and operate on the authenticated user's data.
- File uploads are checked by detected content type. Supported types currently include JPEG, PNG, GIF, WebP, PDF, and plain text.
- Each user has a 30 GiB storage quota. Trashed files continue to count until permanently deleted; uploads that exceed the remaining quota are rejected.
- The maximum multipart file and request sizes are 100 MB.
- File contents are stored under the configured `STORAGE_ROOT`, in per-user directories with generated storage names.
- File contents are encrypted with Google Tink's streaming AEAD (AES-256-GCM-HKDF) before they are written to disk; see [File encryption at rest](#file-encryption-at-rest).

## File encryption at rest

Files are encrypted end to end at the storage layer so that plaintext contents are never visible to someone with database or filesystem access alone.

### How it works

- Every new upload is encrypted with **Google Tink's Streaming AEAD** (AES-256-GCM-HKDF, 256-bit keys, 4 KB segments) before it is written to disk, and is decrypted transparently while the download endpoint streams it back to the authorized owner. No plaintext is ever persisted to the storage root, and nothing is stored in the database except metadata (name and size).
- Encryption and decryption are **streaming**: content is piped through Tink's streaming primitive in small buffers rather than buffered whole in memory, so uploads and downloads use constant memory regardless of file size, and no partially written plaintext ever exists on disk (uploads land as atomic `*.part` -> final-name moves).
- The stored ciphertext is produced entirely by Tink: it frames the content into authenticated segments and embeds the key information needed to decrypt it, so the application manages no custom header or per-file key id.
- Each segment is authenticated, so any tampering, corruption, or wrong-key attempt is detected while the file is read; the download fails rather than silently returning modified or truncated content.

### Key management

- Encryption uses a **single Google Tink keyset**, supplied through `FILE_ENCRYPTION_KEYSET` as either a **path to a JSON keyset file** or a **Base64-encoded JSON keyset payload**. The keyset is never written to disk next to the data and never stored in the database. The storage root and the database only ever see encrypted bytes.
- The backend refuses to start when the keyset is missing, unreadable, undecodable, or invalid, so a misconfiguration can never silently result in plaintext being stored.
- Back the keyset up as one securely stored artifact, together with the storage root. **If the keyset is lost, every file encrypted under it is unrecoverable**, so the keyset backup and the storage backup should be treated as an inseparable pair.

A JSON keyset is a small document listing the key material and its parameters. It must be kept secret. Keep it out of source control and restrict filesystem access to the account that runs the backend.

### Key rotation (manual, for now)

A Tink keyset can hold several keys: one primary key is used for new writes, and all retained keys stay available for decrypting existing files. Rotation is a manual keyset update; automated rotation is intentionally out of scope for now.

1. Add a fresh AES-256-GCM-HKDF key to the existing keyset and promote it to primary (Tink's `KeysetManager.rotate(...)`), keeping the previous key in the keyset.
2. Deploy the updated keyset via `FILE_ENCRYPTION_KEYSET` and restart. New uploads are encrypted with the new primary key; existing files continue to decrypt with the previous key.
3. Retire (remove) the old key from the keyset only once no stored files still depend on it.

Alternatively, to rotate to a completely separate keyset, re-encrypt existing files (a decrypt + re-encrypt pass over the storage root) and switch `FILE_ENCRYPTION_KEYSET` once no files remain under the old keyset. Keep the old keyset backed up until the pass completes.

### Existing files and migration

Files stored before this feature is deployed remain readable: downloads serve plaintext legacy files as-is (the `files.encrypted` column marks the difference, defaulting `false`). New uploads are always encrypted. Legacy content can be migrated by downloading and re-uploading it through the API; there is no automatic bulk migration.

### Recovery procedures

- **Keyset temporarily misconfigured:** restore the correct keyset and restart; files become readable again immediately because the keyset carries the key material.
- **Keyset permanently lost:** files encrypted under that keyset are not recoverable. This is why the keyset backup and the storage backup must be kept together.
- **Suspected tampering:** affected downloads fail with an authentication error; compare the stored ciphertext with an intact backup to investigate which copy changed.

### Tests

The encryption behavior is covered by unit tests that run without a database. Each test mints a throwaway in-memory Tink keyset, so no key material is committed:

- `com.homecloud.crypto.FileEncryptorTest` — round trips (small, empty, large, variable chunk sizes), plaintext-leak detection, tampering, truncation, wrong-key rejection, and non-ciphertext rejection.
- `com.homecloud.crypto.FileEncryptionKeyProviderTest` — loading a keyset from raw JSON, Base64, and a file; stable fingerprints across delivery modes; and fail-fast startup validation for every misconfiguration.
- `com.homecloud.file.FileStorageServiceTest` — files are on disk encrypted (never plaintext), decrypt transparently on load, correct plaintext content length, legacy passthrough, cleanup of temporary files on failure, and path traversal protection.
- `com.homecloud.file.FileServiceTest` — uploads are marked encrypted, downloads decrypt encrypted files and pass legacy files through, and permanent deletion removes encrypted content.




