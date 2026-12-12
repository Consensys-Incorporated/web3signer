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
package tech.pegasys.web3signer.signing;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.enclave.host.DevKeyReleaseBroker;
import tech.pegasys.web3signer.enclave.host.KeyBundle;
import tech.pegasys.web3signer.enclave.host.KeyBundleFile;
import tech.pegasys.web3signer.enclave.host.KeySealer;
import tech.pegasys.web3signer.enclave.transport.TestChannelPki;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Dev platform key bundles, as {@code web3signer enclave seal --platform=dev} writes them, with
 * {@link TestChannelPki#ca()} as the trust certificate, so that the client certificate of {@link
 * TestChannelPki#clientFiles()} may use the keys.
 */
public final class TestKeyBundles {
  private static final SecureRandom RANDOM = new SecureRandom();

  private TestKeyBundles() {}

  /** Writes a new random dev master key to {@code file}. */
  public static Path writeMasterKey(final Path file) {
    final byte[] key = new byte[32];
    RANDOM.nextBytes(key);
    try {
      return Files.writeString(file, HexFormat.of().formatHex(key) + "\n");
    } catch (final IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /**
   * Seals {@code keys} under the dev master key in {@code masterKeyFile} and writes the bundle to
   * {@code bundleFile}, replacing any file there.
   */
  public static Path seal(
      final Path masterKeyFile, final List<BLSKeyPair> keys, final Path bundleFile) {
    try (DevKeyReleaseBroker broker = DevKeyReleaseBroker.fromFile(masterKeyFile)) {
      final Path rawKeys = Files.createTempFile("raw-keys", ".txt");
      try {
        Files.writeString(
            rawKeys,
            keys.stream()
                .map(key -> key.getSecretKey().toBytes().toUnprefixedHexString())
                .collect(Collectors.joining("\n", "", "\n")));
        new KeySealer(broker)
            .sealToFile(
                new KeySealer.Sources(null, null, null, rawKeys),
                TestChannelPki.shared().ca(),
                bundleFile);
      } finally {
        Files.delete(rawKeys);
      }
      return bundleFile;
    } catch (final IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /**
   * Writes a bundle that claims to be sealed with AWS KMS key {@code keyArn}, for tests that only
   * read it: its data key opens with no KMS key.
   */
  public static Path writeAwsKmsBundle(final String keyArn, final Path bundleFile) {
    final Path masterKey = writeMasterKey(bundleFile.resolveSibling("aws-kms-bundle-master.key"));
    try {
      final KeyBundle dev =
          KeyBundleFile.read(seal(masterKey, List.of(BLSKeyPair.random(RANDOM)), bundleFile));
      final KeyBundle.Dek dek =
          new KeyBundle.Dek(KeyBundle.Provider.AWS_KMS, keyArn, Map.of(), dev.dek().wrapped());
      KeyBundleFile.write(new KeyBundle(dek, dev.trust(), dev.keys()), bundleFile);
      Files.delete(masterKey);
      return bundleFile;
    } catch (final IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
