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
package tech.pegasys.web3signer.enclave.host;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.bls.BLSSecretKey;
import tech.pegasys.web3signer.bls.keystore.KeyStore;
import tech.pegasys.web3signer.bls.keystore.KeyStoreLoader;
import tech.pegasys.web3signer.bls.keystore.KeyStoreValidationException;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedTrust;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Stream;

import com.fasterxml.jackson.core.JsonLocation;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * Seals BLS keys into a {@link KeyBundle}: each secret is AES-256-GCM encrypted under a fresh data
 * key from the {@link KeyReleaseBroker}, with its public key as additional data. The trust
 * certificate, which says who may use the keys, is authenticated under the same data key: a GCM tag
 * over an empty plaintext with {@link SealedTrust#additionalData} of the certificate (a label, then
 * the DER) as additional data, so that the tag cannot pass for a sealed key. Runs on the operator's
 * machine; never prints or logs a secret.
 */
public final class KeySealer {
  private static final Logger LOG = LogManager.getLogger();
  // trailing content means a damaged file, not a second value to ignore
  private static final ObjectMapper JSON =
      new ObjectMapper().enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
  private static final int KEY_CERT_SIGN = 5;
  private static final String KEY_USAGE_OID = "2.5.29.15";

  private final KeyReleaseBroker broker;

  public KeySealer(final KeyReleaseBroker broker) {
    this.broker = broker;
  }

  /**
   * Where the keys come from. Null fields are unused.
   *
   * @param keystoresPath directory of EIP-2335 keystores ({@code *.json})
   * @param keystoresPasswordFile one password for every keystore
   * @param keystoresPasswordsPath directory with {@code <keystore name>.txt} password files
   * @param rawKeysFile one hex secret per line
   */
  public record Sources(
      Path keystoresPath,
      Path keystoresPasswordFile,
      Path keystoresPasswordsPath,
      Path rawKeysFile) {

    /**
     * Fails when a source is not there, such as a mistyped path. Cheap, so that it can run before a
     * data key is asked for.
     */
    void checkPresent() {
      requireDirectory(keystoresPath, "Keystores directory");
      requireFile(keystoresPasswordFile, "Keystores password file");
      requireDirectory(keystoresPasswordsPath, "Keystores passwords directory");
      requireFile(rawKeysFile, "Raw keys file");
    }

    private static void requireDirectory(final Path path, final String what) {
      if (path != null && !Files.isDirectory(path)) {
        throw new EnclaveHostException(what + " " + path + " does not exist or is not a directory");
      }
    }

    private static void requireFile(final Path path, final String what) {
      if (path != null && !Files.isRegularFile(path)) {
        throw new EnclaveHostException(what + " " + path + " does not exist or is not a file");
      }
    }

    /**
     * Reads the key pairs. Fails on zero keys and on a public key seen twice. The caller destroys
     * the keys when done with them; on a failure the keys read so far are destroyed here.
     */
    List<BLSKeyPair> readKeyPairs() {
      final List<BLSKeyPair> keys = new ArrayList<>();
      try {
        if (keystoresPath == null
            && (keystoresPasswordFile != null || keystoresPasswordsPath != null)) {
          throw new EnclaveHostException(
              "Keystore passwords were given without a keystores directory");
        }
        final Function<Path, String> passwordFor = keystoresPath != null ? passwordLookup() : null;
        final List<Path> keystores = keystoresPath != null ? keystoreFiles() : List.of();
        // Counted before any keystore is decrypted: each decrypt is slow, and the data key is in
        // memory all the while.
        checkKeyLimit(keystores.size() + rawKeyCount());
        // one at a time: each scrypt decrypt can take hundreds of MB of heap
        for (final Path keystore : keystores) {
          keys.add(decryptKeystore(keystore, passwordFor));
        }
        if (rawKeysFile != null) {
          readRawKeys(keys);
        }
        if (keys.isEmpty()) {
          throw new EnclaveHostException("No keys to seal");
        }
        checkKeyLimit(keys.size());
        final Set<Bytes> publicKeys = new HashSet<>();
        for (final BLSKeyPair key : keys) {
          if (!publicKeys.add(key.getPublicKey().toBytesCompressed())) {
            throw new EnclaveHostException(
                "Duplicate public key " + key.getPublicKey().toBytesCompressed().toHexString());
          }
        }
        return keys;
      } catch (final RuntimeException | Error e) {
        destroy(keys);
        throw e;
      }
    }

    /**
     * The keystores in the directory, in file name order. Reads and parses every {@code *.json}
     * entry, which is cheap next to decrypting one, to leave out those that are not keystores.
     */
    private List<Path> keystoreFiles() {
      final List<Path> files;
      try (Stream<Path> listing = Files.list(keystoresPath)) {
        // by name only: an entry that is not a readable file fails later, and is not left out
        files =
            listing
                .filter(p -> p.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".json"))
                .sorted()
                .toList();
      } catch (final IOException e) {
        throw new EnclaveHostException("Cannot read keystores directory " + keystoresPath, e);
      }
      final List<Path> keystores = new ArrayList<>();
      for (final Path file : files) {
        if (looksLikeKeystore(file, readKeystoreFile(file))) {
          keystores.add(file);
        } else {
          LOG.warn("Skipping {}: not an EIP-2335 keystore (no crypto section)", file);
        }
      }
      return keystores;
    }

    /** Number of keys in the raw keys file, without keeping its lines; 0 without such a file. */
    private int rawKeyCount() {
      if (rawKeysFile == null) {
        return 0;
      }
      try (Stream<String> lines = Files.lines(rawKeysFile)) {
        return (int) Math.min(Integer.MAX_VALUE, lines.filter(line -> !line.isBlank()).count());
      } catch (final IOException | UncheckedIOException e) {
        throw new EnclaveHostException("Cannot read raw keys file " + rawKeysFile, e);
      }
    }

    /** The key in the keystore {@code file}. */
    private BLSKeyPair decryptKeystore(final Path file, final Function<Path, String> passwordFor) {
      final String json = readKeystoreFile(file);
      final String password = passwordFor.apply(file);
      final BLSKeyPair key;
      try {
        key = KeyStore.decrypt(password, KeyStoreLoader.loadFromString(json));
      } catch (final KeyStoreValidationException e) {
        throw new EnclaveHostException(
            "Keystore " + file + " could not be decrypted: " + e.getMessage(), e);
      } catch (final RuntimeException e) {
        // Teku's message for an out of range secret carries the secret, so drop the cause
        throw new EnclaveHostException("Keystore " + file + " does not hold a valid BLS secret");
      }
      final byte[] secret = secretBytes(key);
      final boolean zero = isZero(secret);
      Arrays.fill(secret, (byte) 0);
      if (zero) {
        throw new EnclaveHostException("Keystore " + file + " holds the zero secret");
      }
      return key;
    }

    /** The single password, read once, or a lookup of {@code <keystore name>.txt}. */
    private Function<Path, String> passwordLookup() {
      if ((keystoresPasswordFile == null) == (keystoresPasswordsPath == null)) {
        throw new EnclaveHostException(
            "Keystores need exactly one of a password file or a passwords directory");
      }
      if (keystoresPasswordFile != null) {
        final String password = readPassword(keystoresPasswordFile);
        return keystore -> password;
      }
      return keystore -> {
        final String name = keystore.getFileName().toString();
        return readPassword(
            keystoresPasswordsPath.resolve(
                name.substring(0, name.length() - ".json".length()) + ".txt"));
      };
    }

    private String readPassword(final Path passwordFile) {
      try {
        return Files.readString(passwordFile);
      } catch (final IOException e) {
        throw new EnclaveHostException("Cannot read password file " + passwordFile, e);
      }
    }

    /**
     * Whether {@code file} is a JSON object with a {@code crypto} section, as every EIP-2335
     * keystore is. Other JSON, such as a {@code deposit_data-*.json}, is skipped. Malformed JSON,
     * an empty file and trailing content fail, so that a damaged keystore is never dropped
     * silently.
     */
    private boolean looksLikeKeystore(final Path file, final String json) {
      try {
        final JsonNode root = JSON.readTree(json);
        if (root == null || root.isMissingNode()) {
          throw new EnclaveHostException("Keystore " + file + " is empty");
        }
        return root.isObject() && root.has("crypto");
      } catch (final JsonProcessingException e) {
        // Jackson's message quotes the text it could not read, which can be a secret when a raw
        // keys file sits among the keystores: drop the cause and say only where
        final JsonLocation at = e.getLocation();
        throw new EnclaveHostException(
            "Cannot parse "
                + file
                + " as JSON"
                + (at == null
                    ? ""
                    : " at line " + at.getLineNr() + ", column " + at.getColumnNr()));
      }
    }

    private String readKeystoreFile(final Path file) {
      // a directory, or a link to a volume that is not mounted: a key would be missing
      if (!Files.isRegularFile(file)) {
        throw new EnclaveHostException("Keystore " + file + " is not a readable file");
      }
      try {
        return Files.readString(file);
      } catch (final IOException e) {
        throw new EnclaveHostException("Cannot read keystore " + file, e);
      }
    }

    /** Provisioning would stop at the limit, after the bundle was sealed and shipped. */
    private static void checkKeyLimit(final int count) {
      if (count > Protocol.MAX_KEYS) {
        throw new EnclaveHostException(
            count
                + " keys are more than the "
                + Protocol.MAX_KEYS
                + " one enclave signer can hold; seal them into several bundles");
      }
    }

    /** Adds the key of each line to {@code keys}, which so holds them if a later line fails. */
    private void readRawKeys(final List<BLSKeyPair> keys) {
      final List<String> lines;
      try {
        lines = Files.readAllLines(rawKeysFile);
      } catch (final IOException e) {
        throw new EnclaveHostException("Cannot read raw keys file " + rawKeysFile, e);
      }
      for (int i = 0; i < lines.size(); i++) {
        final String line = lines.get(i).trim();
        if (line.isEmpty()) {
          continue;
        }
        try {
          keys.add(rawSecret(line));
        } catch (final RuntimeException e) {
          // the exception message could carry the secret, so report the line number only
          throw new EnclaveHostException(
              "Raw keys file line "
                  + (i + 1)
                  + " is not a valid secret: expected 64 hex characters, not zero and below the"
                  + " curve order");
        }
      }
    }

    /** Exactly 32 bytes: {@code Bytes32.fromHexString} would pad a short value with zeros. */
    private BLSKeyPair rawSecret(final String line) {
      final String hex = line.startsWith("0x") || line.startsWith("0X") ? line.substring(2) : line;
      if (hex.length() != 2 * Bytes32.SIZE) {
        throw new IllegalArgumentException("wrong length");
      }
      final byte[] secret = HexFormat.of().parseHex(hex);
      try {
        if (isZero(secret)) {
          throw new IllegalArgumentException("zero");
        }
        return new BLSKeyPair(BLSSecretKey.fromBytes(Bytes32.wrap(secret)));
      } finally {
        // the key holds its own copy
        Arrays.fill(secret, (byte) 0);
      }
    }
  }

  /**
   * The secret of {@code key} in an array of its own, for the caller to zero: {@code toBytes()}
   * makes a new array on each call, and {@code toArray()} would copy it once more and leave the
   * first behind.
   */
  private static byte[] secretBytes(final BLSKeyPair key) {
    return key.getSecretKey().toBytes().toArrayUnsafe();
  }

  private static boolean isZero(final byte[] bytes) {
    int bits = 0;
    for (final byte b : bytes) {
      bits |= b;
    }
    return bits == 0;
  }

  /** Zeroes the secret of each key. The public keys stay usable. */
  static void destroy(final List<BLSKeyPair> keys) {
    keys.forEach(key -> key.getSecretKey().destroy());
  }

  /**
   * Outcome of sealing.
   *
   * @param keyCount number of sealed keys
   * @param keyId the key that wraps the data key: the KMS key ARN, or {@code dev}
   */
  public record Result(int keyCount, String keyId) {}

  /**
   * Reads the keys, seals them with {@code trustCertificate} and writes the bundle to {@code
   * output}, replacing any file there.
   */
  public Result sealToFile(
      final Sources sources, final X509Certificate trustCertificate, final Path output) {
    final KeyBundle bundle;
    // the paths, the trust certificate and the data key first, so that a wrong path fails before
    // the KMS call, and an inaccessible KMS key before the slow decrypts
    sources.checkPresent();
    final byte[] trust = trustCertificateDer(trustCertificate);
    final Path directory = output.toAbsolutePath().getParent();
    if (directory == null || !Files.isDirectory(directory)) {
      throw new EnclaveHostException(
          "Cannot write bundle " + output + ": no such directory " + directory);
    }
    if (!Files.isWritable(directory)) {
      throw new EnclaveHostException(
          "Cannot write bundle " + output + ": permission denied for directory " + directory);
    }
    try (KeyReleaseBroker.DataKey dataKey = broker.newDataKey()) {
      final List<BLSKeyPair> keys = sources.readKeyPairs();
      try {
        bundle = seal(dataKey, trust, keys);
      } finally {
        // sealed or not, the secrets are not needed any more
        destroy(keys);
      }
    }
    try {
      KeyBundleFile.write(bundle, output);
    } catch (final IOException e) {
      throw new EnclaveHostException("Cannot write bundle " + output, e);
    }
    return new Result(bundle.keys().size(), bundle.dek().keyId());
  }

  /**
   * Seals {@code keys} under a new data key, whose plaintext is zeroed before returning. For tests,
   * which build bundles in memory; the keys are the caller's and are not destroyed.
   */
  KeyBundle seal(final List<BLSKeyPair> keys, final X509Certificate trustCertificate) {
    final byte[] trust = trustCertificateDer(trustCertificate);
    try (KeyReleaseBroker.DataKey dataKey = broker.newDataKey()) {
      return seal(dataKey, trust, keys);
    }
  }

  /**
   * The DER of {@code certificate}, once it fits a {@code LOAD_TRUST} request, is valid now, has a
   * key usage that can be read if it has one and, as a CA with key usage, may sign certificates:
   * the enclave refuses it otherwise, and only after the bundle is sealed and released.
   */
  private static byte[] trustCertificateDer(final X509Certificate certificate) {
    final byte[] der;
    try {
      der = certificate.getEncoded();
    } catch (final CertificateEncodingException e) {
      throw new EnclaveHostException("The trust certificate cannot be encoded", e);
    }
    if (der.length > Protocol.MAX_CERTIFICATE_SIZE) {
      throw new EnclaveHostException(
          "The trust certificate is larger than " + Protocol.MAX_CERTIFICATE_SIZE + " bytes");
    }
    try {
      certificate.checkValidity();
    } catch (final CertificateExpiredException | CertificateNotYetValidException e) {
      throw new EnclaveHostException(
          "The trust certificate is not valid now (valid "
              + certificate.getNotBefore().toInstant()
              + " to "
              + certificate.getNotAfter().toInstant()
              + ")");
    }
    final boolean[] keyUsage = certificate.getKeyUsage();
    // a key usage extension that does not parse reads as absent, which would allow everything
    if (keyUsage == null && certificate.getExtensionValue(KEY_USAGE_OID) != null) {
      throw new EnclaveHostException("The trust certificate has a key usage that cannot be read");
    }
    if (certificate.getBasicConstraints() >= 0 && keyUsage != null && !keyUsage[KEY_CERT_SIGN]) {
      throw new EnclaveHostException(
          "The trust certificate is a CA whose key usage does not allow certificate signing");
    }
    return der;
  }

  private KeyBundle seal(
      final KeyReleaseBroker.DataKey dataKey, final byte[] trust, final List<BLSKeyPair> keys) {
    // one cipher for the whole bundle, cleared on close
    try (AesGcm gcm = new AesGcm(dataKey.plaintext())) {
      // an empty plaintext: the ciphertext is the 16-byte tag over the labelled certificate
      final AesGcm.Sealed sealed = gcm.seal(SealedTrust.additionalData(trust), new byte[0]);
      final SealedTrust sealedTrust = new SealedTrust(sealed.nonce(), sealed.ciphertext(), trust);
      return new KeyBundle(
          dataKey.dek(), sealedTrust, keys.stream().map(key -> seal(gcm, key)).toList());
    }
  }

  private SealedKey seal(final AesGcm gcm, final BLSKeyPair key) {
    final byte[] publicKey = key.getPublicKey().toBytesCompressed().toArray();
    final byte[] secret = secretBytes(key);
    try {
      final AesGcm.Sealed sealed = gcm.seal(publicKey, secret);
      return new SealedKey(publicKey, sealed.nonce(), sealed.ciphertext());
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }
}
