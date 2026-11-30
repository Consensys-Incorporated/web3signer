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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * Seals BLS keys into a {@link KeyBundle}: each secret is AES-256-GCM encrypted under a fresh data
 * key from the {@link KeyReleaseBroker}, with its public key as additional data. Runs on the
 * operator's machine; never prints or logs a secret.
 */
public final class KeySealer {
  private static final Logger LOG = LogManager.getLogger();
  private static final ObjectMapper JSON = new ObjectMapper();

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

    /** Reads the key pairs. Fails on zero keys and on a public key seen twice. */
    List<BLSKeyPair> readKeyPairs() {
      final List<BLSKeyPair> keys = new ArrayList<>();
      if (keystoresPath != null) {
        keys.addAll(decryptKeystores());
      }
      if (rawKeysFile != null) {
        keys.addAll(readRawKeys());
      }
      if (keys.isEmpty()) {
        throw new EnclaveHostException("No keys to seal");
      }
      final Set<Bytes> publicKeys = new HashSet<>();
      for (final BLSKeyPair key : keys) {
        if (!publicKeys.add(key.getPublicKey().toBytesCompressed())) {
          throw new EnclaveHostException(
              "Duplicate public key " + key.getPublicKey().toBytesCompressed().toHexString());
        }
      }
      return keys;
    }

    private List<BLSKeyPair> decryptKeystores() {
      final Function<Path, String> passwordFor = passwordLookup();
      final List<Path> files;
      try (Stream<Path> listing = Files.list(keystoresPath)) {
        files =
            listing
                .filter(Files::isRegularFile)
                .filter(p -> p.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".json"))
                .sorted()
                .toList();
      } catch (final IOException e) {
        throw new EnclaveHostException("Cannot read keystores directory " + keystoresPath, e);
      }
      final List<BLSKeyPair> keys = new ArrayList<>();
      for (final Path file : files) {
        if (!looksLikeKeystore(file)) {
          LOG.warn("Skipping {}: not an EIP-2335 keystore (no crypto section)", file);
          continue;
        }
        final String password = passwordFor.apply(file);
        final BLSKeyPair key;
        try {
          key = KeyStore.decrypt(password, KeyStoreLoader.loadFromFile(file.toUri()));
        } catch (final KeyStoreValidationException e) {
          throw new EnclaveHostException("Keystore " + file + " could not be decrypted", e);
        } catch (final RuntimeException e) {
          // Teku's message for an out of range secret carries the secret, so drop the cause
          throw new EnclaveHostException("Keystore " + file + " does not hold a valid BLS secret");
        }
        if (key.getSecretKey().toBytes().isZero()) {
          throw new EnclaveHostException("Keystore " + file + " holds the zero secret");
        }
        keys.add(key);
      }
      return keys;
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
     * keystore is. Other JSON, such as a {@code deposit_data-*.json}, is skipped. Malformed JSON
     * fails, so that a damaged keystore is never dropped silently.
     */
    private boolean looksLikeKeystore(final Path file) {
      try {
        final JsonNode root = JSON.readTree(file.toFile());
        return root != null && root.isObject() && root.has("crypto");
      } catch (final IOException e) {
        throw new EnclaveHostException("Cannot parse " + file + " as JSON", e);
      }
    }

    private List<BLSKeyPair> readRawKeys() {
      final List<String> lines;
      try {
        lines = Files.readAllLines(rawKeysFile);
      } catch (final IOException e) {
        throw new EnclaveHostException("Cannot read raw keys file " + rawKeysFile, e);
      }
      final List<BLSKeyPair> keys = new ArrayList<>();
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
      return keys;
    }

    /** Exactly 32 bytes: {@code Bytes32.fromHexString} would pad a short value with zeros. */
    private BLSKeyPair rawSecret(final String line) {
      final String hex = line.startsWith("0x") || line.startsWith("0X") ? line.substring(2) : line;
      if (hex.length() != 2 * Bytes32.SIZE) {
        throw new IllegalArgumentException("wrong length");
      }
      final Bytes32 secret = Bytes32.wrap(HexFormat.of().parseHex(hex));
      if (secret.isZero()) {
        throw new IllegalArgumentException("zero");
      }
      return new BLSKeyPair(BLSSecretKey.fromBytes(secret));
    }
  }

  /**
   * Outcome of sealing.
   *
   * @param keyCount number of sealed keys
   * @param keyId the key that wraps the data key: the KMS key ARN, or {@code dev}
   */
  public record Result(int keyCount, String keyId) {}

  /**
   * Reads the keys, seals them and writes the bundle to {@code output}, replacing any file there.
   */
  public Result sealToFile(final Sources sources, final Path output) {
    final KeyBundle bundle = seal(sources.readKeyPairs());
    try {
      KeyBundleFile.write(bundle, output);
    } catch (final IOException e) {
      throw new EnclaveHostException("Cannot write bundle " + output, e);
    }
    return new Result(bundle.keys().size(), bundle.dek().keyId());
  }

  /** Seals {@code keys} under a new data key, whose plaintext is zeroed before returning. */
  KeyBundle seal(final List<BLSKeyPair> keys) {
    try (KeyReleaseBroker.DataKey dataKey = broker.newDataKey()) {
      return new KeyBundle(
          dataKey.dek(), keys.stream().map(key -> seal(dataKey.plaintext(), key)).toList());
    }
  }

  private SealedKey seal(final byte[] dataKey, final BLSKeyPair key) {
    final byte[] publicKey = key.getPublicKey().toBytesCompressed().toArray();
    final byte[] secret = key.getSecretKey().toBytes().toArray();
    try {
      final AesGcm.Sealed sealed = AesGcm.seal(dataKey, publicKey, secret);
      return new SealedKey(publicKey, sealed.nonce(), sealed.ciphertext());
    } finally {
      Arrays.fill(secret, (byte) 0);
    }
  }
}
