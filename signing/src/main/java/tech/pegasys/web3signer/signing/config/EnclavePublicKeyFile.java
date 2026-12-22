/*
 * Copyright 2026 Consensys Incorporated.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package tech.pegasys.web3signer.signing.config;

import static java.nio.charset.StandardCharsets.US_ASCII;

import java.io.Closeable;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.UUID;

/**
 * The enclave signer's TLS public key, as a PEM {@code PUBLIC KEY} file: {@code web3signer enclave
 * provision} writes it once it has checked the key against the enclave's attestation document, and
 * Web3Signer pins the key it holds.
 */
public final class EnclavePublicKeyFile {
  private static final String BEGIN = "-----BEGIN PUBLIC KEY-----";
  private static final String END = "-----END PUBLIC KEY-----";
  private static final int LINE_LENGTH = 64;

  private EnclavePublicKeyFile() {}

  /**
   * The DER SubjectPublicKeyInfo of the EC key in {@code file}.
   *
   * @throws java.nio.file.NoSuchFileException when the file does not exist
   * @throws IOException when it cannot be read or holds no PEM EC public key
   */
  public static byte[] read(final Path file) throws IOException {
    final String pem = Files.readString(file, US_ASCII);
    final int begin = pem.indexOf(BEGIN);
    final int end = pem.indexOf(END);
    if (begin < 0 || end < begin) {
      throw notAKey(file, null);
    }
    try {
      final byte[] spki =
          Base64.getMimeDecoder().decode(pem.substring(begin + BEGIN.length(), end).strip());
      KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki));
      return spki;
    } catch (final IllegalArgumentException | GeneralSecurityException e) {
      throw notAKey(file, e);
    }
  }

  /**
   * Writes {@code spki} as PEM to {@code file}, replacing it atomically: a reader sees the old key
   * or the new one.
   */
  public static void write(final Path file, final byte[] spki) throws IOException {
    final String body =
        Base64.getMimeEncoder(LINE_LENGTH, "\n".getBytes(US_ASCII)).encodeToString(spki);
    final String pem = BEGIN + "\n" + body + "\n" + END + "\n";
    final Path temp = file.resolveSibling(file.getFileName() + ".tmp-" + UUID.randomUUID());
    // as a resource, so a failed delete is added to a write error rather than hiding it
    try (Closeable _ = () -> Files.deleteIfExists(temp)) {
      Files.writeString(
          temp, pem, US_ASCII, StandardOpenOption.CREATE_NEW, StandardOpenOption.SYNC);
      Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }
  }

  /**
   * Fails as {@link #write} would for {@code file}, without writing: it is a directory, or its
   * directory does not exist or cannot be written, where {@code write} creates the new file before
   * it replaces {@code file}. For a caller that writes only at the end of a long run.
   */
  public static void checkWritable(final Path file) throws IOException {
    if (Files.isDirectory(file)) {
      throw new IOException("Cannot write " + file + ": it is a directory");
    }
    final Path directory = file.toAbsolutePath().getParent();
    if (directory == null || !Files.isDirectory(directory)) {
      throw new IOException("Cannot write " + file + ": no such directory " + directory);
    }
    if (!Files.isWritable(directory)) {
      throw new IOException(
          "Cannot write " + file + ": permission denied for directory " + directory);
    }
  }

  private static IOException notAKey(final Path file, final Exception cause) {
    return new IOException("Not a PEM EC public key: " + file, cause);
  }
}
