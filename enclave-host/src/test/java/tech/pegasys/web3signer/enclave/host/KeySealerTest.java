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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static tech.pegasys.web3signer.bls.keystore.model.Pbkdf2PseudoRandomFunction.HMAC_SHA256;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.bls.keystore.KeyStore;
import tech.pegasys.web3signer.bls.keystore.KeyStoreLoader;
import tech.pegasys.web3signer.bls.keystore.model.CipherFunction;
import tech.pegasys.web3signer.bls.keystore.model.CipherParam;
import tech.pegasys.web3signer.bls.keystore.model.CipherSpec;
import tech.pegasys.web3signer.bls.keystore.model.Pbkdf2Param;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.protocol.ByteVector;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class KeySealerTest {
  private static final SecureRandom RANDOM = new SecureRandom();

  @TempDir Path dir;

  private final byte[] masterKey = randomMasterKey();

  private static byte[] randomMasterKey() {
    final byte[] key = new byte[32];
    RANDOM.nextBytes(key);
    return key;
  }

  private static void writeKeystore(
      final Path directory, final String name, final BLSKeyPair key, final String password)
      throws IOException {
    final Pbkdf2Param kdf = new Pbkdf2Param(32, 2, HMAC_SHA256, Bytes.random(32));
    final CipherSpec cipher =
        new CipherSpec(CipherFunction.AES_128_CTR, new CipherParam(Bytes.random(16)));
    Files.writeString(
        directory.resolve(name + ".json"),
        KeyStoreLoader.toJson(KeyStore.encrypt(key, password, "", kdf, cipher)));
  }

  @Test
  void sealedBundleFileProvisionsEveryKey() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(3);
    for (int i = 0; i < keys.size(); i++) {
      writeKeystore(keystores, "key" + i, keys.get(i), "secret password");
    }
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "secret password");
    final Path bundleFile = dir.resolve("keys.bundle.json");

    final KeySealer.Result sealed;
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey)) {
      sealed =
          new KeySealer(broker)
              .sealToFile(
                  new KeySealer.Sources(keystores, passwordFile, null, null),
                  TestSealSettings.SETTINGS,
                  bundleFile);
    }
    assertThat(sealed).isEqualTo(new KeySealer.Result(3, "dev"));

    try (FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        EnclaveClient client =
            EnclaveClient.create(enclave.address(), EnclaveClient.Options.DEFAULT);
        DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey)) {
      new KeyProvisioner(
              broker,
              client,
              new KeyProvisioner.Options(
                  Duration.ZERO, EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT, false, null))
          .provision(KeyBundleFile.read(bundleFile));
      assertThat(keys).allMatch(enclave::holds);
    }
  }

  @Test
  void settingsAreSealedPerKey() {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(2);
    final Bytes first = keys.get(0).getPublicKey().toBytesCompressed();
    final byte[] feeRecipient = new byte[20];
    Arrays.fill(feeRecipient, (byte) 0x0a);
    final byte[] root = new byte[32];
    Arrays.fill(root, (byte) 7);
    final KeyBundle.Network network = new KeyBundle.Network(root, new byte[] {0, 0, 9, 16});
    final KeySealer.Settings settings =
        new KeySealer.Settings(network, true, false, Map.of(first, Bytes.wrap(feeRecipient)));

    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey);
        FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        EnclaveClient client =
            EnclaveClient.create(enclave.address(), EnclaveClient.Options.DEFAULT)) {
      final KeyBundle bundle = new KeySealer(broker).seal(keys, settings);
      assertThat(bundle.network()).isEqualTo(network);
      final KeySettings withFee = bundle.keys().get(0).settings();
      assertThat(withFee.allowsVoluntaryExits()).isTrue();
      assertThat(withFee.allowsDeposits()).isFalse();
      assertThat(withFee.pinnedFeeRecipient()).hasValue(ByteVector.of(feeRecipient));
      assertThat(withFee.genesisValidatorsRoot().toArray())
          .isEqualTo(network.genesisValidatorsRoot());
      assertThat(withFee.genesisForkVersion().toArray()).isEqualTo(network.genesisForkVersion());
      assertThat(bundle.keys().get(1).settings().pinnedFeeRecipient()).isEmpty();
      assertThat(bundle.keys().get(1).settings().allowsVoluntaryExits()).isTrue();

      // the enclave opens each entry with its public key and settings as additional data
      final KeyProvisioner.Result result =
          new KeyProvisioner(
                  broker,
                  client,
                  new KeyProvisioner.Options(
                      Duration.ZERO, EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT, false, null))
              .provision(bundle);
      assertThat(result.counts()).isEqualTo(new KeyLoadCounts(2, 0, 0));
      assertThat(keys).allMatch(enclave::holds);
    }
  }

  @Test
  void feeRecipientForUnknownKeyFails() throws IOException {
    final Path raw = writeRawKeys(FakeEnclaveSigner.randomKeys(2));
    final Bytes unknown = Bytes.wrap(new byte[48]);
    final KeySealer.Settings settings =
        new KeySealer.Settings(
            TestSealSettings.NETWORK, false, false, Map.of(unknown, Bytes.wrap(new byte[20])));
    final Path output = dir.resolve("out.json");
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey)) {
      assertThatThrownBy(
              () ->
                  new KeySealer(broker)
                      .sealToFile(new KeySealer.Sources(null, null, null, raw), settings, output))
          .isInstanceOf(EnclaveHostException.class)
          .hasMessageContaining(unknown.toHexString())
          .hasMessageContaining("not one of the keys being sealed");
    }
    assertThat(output).doesNotExist();
  }

  @Test
  void sealToFileReplacesAnExistingBundle() throws IOException {
    final Path raw = writeRawKeys(FakeEnclaveSigner.randomKeys(2));
    final Path bundleFile = Files.writeString(dir.resolve("keys.bundle.json"), "old");
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey)) {
      new KeySealer(broker)
          .sealToFile(
              new KeySealer.Sources(null, null, null, raw), TestSealSettings.SETTINGS, bundleFile);
    }
    assertThat(KeyBundleFile.read(bundleFile).keys()).hasSize(2);
  }

  @Test
  void sealedKeysAreBoundToTheirPublicKeys() {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(2);
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey)) {
      final KeyBundle bundle = new KeySealer(broker).seal(keys, TestSealSettings.SETTINGS);
      assertThat(bundle.dek().provider()).isEqualTo(KeyBundle.Provider.DEV);
      assertThat(bundle.keys())
          .extracting(key -> Bytes.wrap(key.pubKey()))
          .containsExactly(
              keys.get(0).getPublicKey().toBytesCompressed(),
              keys.get(1).getPublicKey().toBytesCompressed());
      // a fresh nonce per key
      assertThat(bundle.keys().get(0).nonce()).isNotEqualTo(bundle.keys().get(1).nonce());
    }
  }

  @Test
  void readsKeystoresWithAPasswordDirectoryAndRawKeys() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    final Path passwords = Files.createDirectory(dir.resolve("passwords"));
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(4);
    for (int i = 0; i < 2; i++) {
      writeKeystore(keystores, "key" + i, keys.get(i), "password " + i);
      Files.writeString(passwords.resolve("key" + i + ".txt"), "password " + i);
    }
    final Path raw =
        Files.writeString(
            dir.resolve("raw.txt"),
            keys.get(2).getSecretKey().toBytes().toHexString()
                + "\n\n  "
                + keys.get(3).getSecretKey().toBytes().toUnprefixedHexString()
                + "  \n");
    assertThat(new KeySealer.Sources(keystores, null, passwords, raw).readKeyPairs())
        .containsExactlyElementsOf(keys);
  }

  @Test
  void failsWhenAKeystorePasswordFileIsMissing() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    final Path passwords = Files.createDirectory(dir.resolve("passwords"));
    writeKeystore(keystores, "key", FakeEnclaveSigner.randomKeys(1).get(0), "pw");
    assertThatThrownBy(() -> new KeySealer.Sources(keystores, null, passwords, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Cannot read password file " + passwords.resolve("key.txt"));
  }

  @Test
  void keystoresNeedExactlyOnePasswordSource() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    final Path file = Files.writeString(dir.resolve("password.txt"), "pw");
    final Path passwords = Files.createDirectory(dir.resolve("passwords"));
    for (final KeySealer.Sources sources :
        List.of(
            new KeySealer.Sources(keystores, null, null, null),
            new KeySealer.Sources(keystores, file, passwords, null))) {
      assertThatThrownBy(sources::readKeyPairs)
          .isInstanceOf(EnclaveHostException.class)
          .hasMessage("Keystores need exactly one of a password file or a passwords directory");
    }
  }

  @Test
  void failsOnPasswordsWithoutAKeystoresDirectory() throws IOException {
    final Path raw = Files.writeString(dir.resolve("raw.txt"), "");
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "secret");
    assertThatThrownBy(() -> new KeySealer.Sources(null, passwordFile, null, raw).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Keystore passwords were given without a keystores directory");
    assertThatThrownBy(() -> new KeySealer.Sources(null, null, dir, raw).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Keystore passwords were given without a keystores directory");
  }

  @Test
  void failsOnAWrongPassword() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    writeKeystore(keystores, "key", FakeEnclaveSigner.randomKeys(1).get(0), "right");
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "wrong");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(
            "Keystore "
                + keystores.resolve("key.json")
                + " could not be decrypted: Failed to decrypt KeyStore, checksum validation"
                + " failed.");
  }

  @Test
  void skipsJsonFilesThatAreNotKeystores() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    final BLSKeyPair key = FakeEnclaveSigner.randomKeys(1).get(0);
    writeKeystore(keystores, "keystore-m_12381_3600_0_0_0", key, "secret password");
    Files.writeString(
        keystores.resolve("deposit_data-1700000000.json"), "[{\"pubkey\":\"ab\",\"amount\":1}]");
    Files.writeString(keystores.resolve("notes.txt"), "not json");
    // EIP-2335 strips control codes from passwords, so a trailing newline is harmless
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "secret password\n");
    assertThat(new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .containsExactly(key);
  }

  @Test
  void decryptsManyKeystoresInFileNameOrder() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(16);
    for (int i = 0; i < keys.size(); i++) {
      writeKeystore(keystores, String.format("keystore-%02d", i), keys.get(i), "pw");
    }
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "pw");
    assertThat(new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .containsExactlyElementsOf(keys);
  }

  @Test
  void failsOnTheSameKeyInTwoKeystores() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    final BLSKeyPair key = FakeEnclaveSigner.randomKeys(1).get(0);
    writeKeystore(keystores, "a", key, "pw");
    writeKeystore(keystores, "b", key, "pw");
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "pw");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Duplicate public key " + key.getPublicKey().toBytesCompressed());
  }

  @Test
  void getsTheDataKeyBeforeReadingAnyKeys() throws IOException {
    final DevKeyReleaseBroker closed = new DevKeyReleaseBroker(masterKey);
    closed.close();
    final Path raw = Files.writeString(dir.resolve("raw.txt"), "not a key\n");
    final KeySealer.Sources unreadable = new KeySealer.Sources(null, null, null, raw);
    assertThatThrownBy(
            () ->
                new KeySealer(closed)
                    .sealToFile(unreadable, TestSealSettings.SETTINGS, dir.resolve("out.json")))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("The dev key release broker is closed");
  }

  @Test
  void checksThatTheSourcesExistBeforeTheDataKey() throws IOException {
    final DevKeyReleaseBroker closed = new DevKeyReleaseBroker(masterKey);
    closed.close();
    final KeySealer sealer = new KeySealer(closed);
    final Path output = dir.resolve("out.json");
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    final Path file = Files.writeString(dir.resolve("file.txt"), "x");
    final Path missing = dir.resolve("typo");

    assertThatThrownBy(
            () ->
                sealer.sealToFile(
                    new KeySealer.Sources(missing, file, null, null),
                    TestSealSettings.SETTINGS,
                    output))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Keystores directory " + missing + " does not exist or is not a directory");
    assertThatThrownBy(
            () ->
                sealer.sealToFile(
                    new KeySealer.Sources(keystores, missing, null, null),
                    TestSealSettings.SETTINGS,
                    output))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Keystores password file " + missing + " does not exist or is not a file");
    assertThatThrownBy(
            () ->
                sealer.sealToFile(
                    new KeySealer.Sources(keystores, null, missing, null),
                    TestSealSettings.SETTINGS,
                    output))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(
            "Keystores passwords directory " + missing + " does not exist or is not a directory");
    assertThatThrownBy(
            () ->
                sealer.sealToFile(
                    new KeySealer.Sources(null, null, null, missing),
                    TestSealSettings.SETTINGS,
                    output))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Raw keys file " + missing + " does not exist or is not a file");
  }

  @Test
  void destroyZeroesEverySecretAndKeepsThePublicKeys() {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(3);
    final List<Bytes> publicKeys =
        keys.stream().map(key -> (Bytes) key.getPublicKey().toBytesCompressed()).toList();
    KeySealer.destroy(keys);
    assertThat(keys).allMatch(key -> key.getSecretKey().toBytes().isZero());
    assertThat(keys)
        .extracting(key -> (Bytes) key.getPublicKey().toBytesCompressed())
        .containsExactlyElementsOf(publicKeys);
  }

  @Test
  void sealingInMemoryLeavesTheCallersKeysIntact() {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(2);
    final List<Bytes> secrets =
        keys.stream().map(key -> (Bytes) key.getSecretKey().toBytes()).toList();
    new KeySealer(new DevKeyReleaseBroker(masterKey)).seal(keys, TestSealSettings.SETTINGS);
    assertThat(keys)
        .extracting(key -> (Bytes) key.getSecretKey().toBytes())
        .containsExactlyElementsOf(secrets);
  }

  @Test
  void wipesTheDataKeyAfterSealing() throws IOException {
    final Path raw = writeRawKeys(FakeEnclaveSigner.randomKeys(2));
    try (RecordingBroker broker = new RecordingBroker(new DevKeyReleaseBroker(masterKey))) {
      new KeySealer(broker)
          .sealToFile(
              new KeySealer.Sources(null, null, null, raw),
              TestSealSettings.SETTINGS,
              dir.resolve("out.json"));
      assertThat(broker.dataKey).containsOnly(0);
    }
  }

  @Test
  void wipesTheDataKeyWhenReadingTheKeysFails() throws IOException {
    final Path raw = Files.writeString(dir.resolve("raw.txt"), "not a key\n");
    try (RecordingBroker broker = new RecordingBroker(new DevKeyReleaseBroker(masterKey))) {
      assertThatThrownBy(
              () ->
                  new KeySealer(broker)
                      .sealToFile(
                          new KeySealer.Sources(null, null, null, raw),
                          TestSealSettings.SETTINGS,
                          dir.resolve("out.json")))
          .isInstanceOf(EnclaveHostException.class);
      assertThat(broker.dataKey).containsOnly(0);
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "0x"})
  void aRawKeysFileAmongTheKeystoresFailsWithoutPrintingTheSecret(final String prefix)
      throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    // starts with a letter, so that Jackson reads the whole line as one token and quotes it
    final String secret = "ab" + "12".repeat(31);
    Files.writeString(keystores.resolve("keys.json"), prefix + secret + "\n");
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "x");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessageStartingWith(
            "Cannot parse " + keystores.resolve("keys.json") + " as JSON at line 1, column ")
        .hasNoCause()
        .satisfies(e -> assertThat(stackTraceOf(e)).doesNotContain("12".repeat(8)));
  }

  private static String stackTraceOf(final Throwable e) {
    final StringWriter trace = new StringWriter();
    e.printStackTrace(new PrintWriter(trace));
    return trace.toString();
  }

  @Test
  void failsOnAKeystoreLinkThatLeadsNowhere() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    writeKeystore(keystores, "a", FakeEnclaveSigner.randomKeys(1).get(0), "pw");
    final Path link = keystores.resolve("b.json");
    Files.createSymbolicLink(link, dir.resolve("not-mounted").resolve("b.json"));
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "pw");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Keystore " + link + " is not a readable file");
  }

  @Test
  void failsOnADirectoryNamedAsAKeystore() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    writeKeystore(keystores, "a", FakeEnclaveSigner.randomKeys(1).get(0), "pw");
    final Path directory = Files.createDirectory(keystores.resolve("b.json"));
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "pw");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Keystore " + directory + " is not a readable file");
  }

  @Test
  void failsOnMalformedJson() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    Files.writeString(keystores.resolve("key.json"), "{\"crypto\": ");
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "x");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessageStartingWith(
            "Cannot parse " + keystores.resolve("key.json") + " as JSON at line 1, column ")
        .hasNoCause();
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "  \n\t"})
  void failsOnAnEmptyKeystoreEvenWithOtherKeystoresPresent(final String content)
      throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    writeKeystore(keystores, "a", FakeEnclaveSigner.randomKeys(1).get(0), "pw");
    Files.writeString(keystores.resolve("b.json"), content);
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "pw");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Keystore " + keystores.resolve("b.json") + " is empty");
  }

  @Test
  void failsOnMoreKeysThanOneSignerCanHold() throws IOException {
    final StringBuilder lines = new StringBuilder();
    for (int i = 1; i <= Protocol.MAX_KEYS + 1; i++) {
      lines.append(String.format("%064x%n", i));
    }
    final Path raw = Files.writeString(dir.resolve("raw.txt"), lines);
    assertThatThrownBy(() -> new KeySealer.Sources(null, null, null, raw).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(
            "131073 keys are more than the 131072 one enclave signer can hold; seal them into"
                + " several bundles");
  }

  @Test
  void countsTheKeystoresBeforeDecryptingAny() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    writeKeystore(keystores, "a", FakeEnclaveSigner.randomKeys(1).get(0), "pw");
    // not a keystore, so not counted
    Files.writeString(keystores.resolve("deposit_data-1.json"), "[{\"pubkey\": \"ab\"}]");
    final Path wrongPassword = Files.writeString(dir.resolve("password.txt"), "wrong");
    final StringBuilder lines = new StringBuilder();
    for (int i = 1; i <= Protocol.MAX_KEYS; i++) {
      lines.append(String.format("%064x%n", i));
    }
    final Path raw = Files.writeString(dir.resolve("raw.txt"), lines);
    // the limit, and not the wrong password that decrypting the keystore would report
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, wrongPassword, null, raw).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(
            "131073 keys are more than the 131072 one enclave signer can hold; seal them into"
                + " several bundles");
  }

  @Test
  void sealToFileChecksTheOutputDirectoryBeforeTheDataKey() throws IOException {
    final DevKeyReleaseBroker closed = new DevKeyReleaseBroker(masterKey);
    closed.close();
    final Path output = dir.resolve("no-such-directory").resolve("out.json");
    final Path raw = Files.writeString(dir.resolve("raw.txt"), "not a key\n");
    assertThatThrownBy(
            () ->
                new KeySealer(closed)
                    .sealToFile(
                        new KeySealer.Sources(null, null, null, raw),
                        TestSealSettings.SETTINGS,
                        output))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Cannot write bundle " + output + ": no such directory " + output.getParent());
  }

  @Test
  void failsOnContentAfterTheJsonValue() throws IOException {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    Files.writeString(keystores.resolve("key.json"), "{\"pubkey\": \"ab\"} {\"crypto\": {}}");
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "x");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessageStartingWith(
            "Cannot parse " + keystores.resolve("key.json") + " as JSON at line 1, column ")
        .hasNoCause();
  }

  @Test
  void readsRawKeysWithOrWithoutAPrefix() throws IOException {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(3);
    final String hex0 = keys.get(0).getSecretKey().toBytes().toUnprefixedHexString();
    final String hex1 = keys.get(1).getSecretKey().toBytes().toUnprefixedHexString();
    final String hex2 = keys.get(2).getSecretKey().toBytes().toUnprefixedHexString();
    final Path raw =
        Files.writeString(
            dir.resolve("raw.txt"),
            hex0 + "\n0X" + hex1.toUpperCase(Locale.ROOT) + "\n  0x" + hex2 + "  \n");
    assertThat(new KeySealer.Sources(null, null, null, raw).readKeyPairs())
        .containsExactlyElementsOf(keys);
  }

  @Test
  void failsOnAKeySeenTwice() throws IOException {
    final BLSKeyPair key = FakeEnclaveSigner.randomKeys(1).get(0);
    final Path raw = writeRawKeys(List.of(key, key));
    assertThatThrownBy(() -> new KeySealer.Sources(null, null, null, raw).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Duplicate public key " + key.getPublicKey().toBytesCompressed());
  }

  @Test
  void failsWhenThereAreNoKeys() throws IOException {
    final Path raw = Files.writeString(dir.resolve("raw.txt"), "\n\n");
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "x");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, raw).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("No keys to seal");
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "0x1234zz",
        "0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        "0x01",
        "0x111111111111111111111111111111111111111111111111111111111111",
        "0x",
        "0x0000000000000000000000000000000000000000000000000000000000000000",
        "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
      })
  void refusesAnInvalidRawSecretWithoutPrintingIt(final String line) throws IOException {
    final Path raw = Files.writeString(dir.resolve("raw.txt"), "\n" + line + "\n");
    assertThatThrownBy(() -> new KeySealer.Sources(null, null, null, raw).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(
            "Raw keys file line 2 is not a valid secret: expected 64 hex characters, not zero and"
                + " below the curve order")
        .hasNoCause();
  }

  @Test
  void refusesAKeystoreHoldingTheZeroSecret() throws Exception {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    writeKeystoreWithSecret(keystores, "zero", new byte[32], "pw");
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "pw");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage("Keystore " + keystores.resolve("zero.json") + " holds the zero secret");
  }

  @ParameterizedTest
  @ValueSource(ints = {31, 32})
  void refusesAKeystoreWithAnInvalidSecretWithoutPrintingIt(final int length) throws Exception {
    final Path keystores = Files.createDirectory(dir.resolve("keystores"));
    final byte[] secret = new byte[length];
    Arrays.fill(secret, (byte) 0xff);
    writeKeystoreWithSecret(keystores, "bad", secret, "pw");
    final Path passwordFile = Files.writeString(dir.resolve("password.txt"), "pw");
    assertThatThrownBy(
            () -> new KeySealer.Sources(keystores, passwordFile, null, null).readKeyPairs())
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(
            "Keystore " + keystores.resolve("bad.json") + " does not hold a valid BLS secret")
        .hasNoCause();
  }

  private Path writeRawKeys(final List<BLSKeyPair> keys) throws IOException {
    final StringBuilder lines = new StringBuilder();
    keys.forEach(key -> lines.append(key.getSecretKey().toBytes().toHexString()).append('\n'));
    return Files.writeString(dir.resolve("raw.txt"), lines);
  }

  /**
   * Writes a keystore that decrypts to {@code secret} with a valid checksum, bypassing the checks
   * {@code KeyStore.encrypt} makes, so that sealing sees a secret no BLS key pair could hold.
   */
  private static void writeKeystoreWithSecret(
      final Path directory, final String name, final byte[] secret, final String password)
      throws Exception {
    final Bytes salt = Bytes.random(32);
    final Bytes decryptionKey =
        new Pbkdf2Param(32, 2, HMAC_SHA256, salt)
            .generateDecryptionKey(Bytes.wrap(password.getBytes(StandardCharsets.UTF_8)));
    final byte[] iv = Bytes.random(16).toArray();
    final Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
    ctr.init(
        Cipher.ENCRYPT_MODE,
        new SecretKeySpec(decryptionKey.slice(0, 16).toArray(), "AES"),
        new IvParameterSpec(iv));
    final byte[] message = ctr.doFinal(secret);
    final byte[] checksum =
        MessageDigest.getInstance("SHA-256")
            .digest(Bytes.concatenate(decryptionKey.slice(16, 16), Bytes.wrap(message)).toArray());
    final HexFormat hex = HexFormat.of();
    Files.writeString(
        directory.resolve(name + ".json"),
        "{\"crypto\":{\"kdf\":{\"function\":\"pbkdf2\",\"params\":{\"dklen\":32,\"c\":2,"
            + "\"prf\":\"hmac-sha256\",\"salt\":\""
            + hex.formatHex(salt.toArray())
            + "\"},\"message\":\"\"},\"checksum\":{\"function\":\"sha256\",\"params\":{},"
            + "\"message\":\""
            + hex.formatHex(checksum)
            + "\"},\"cipher\":{\"function\":\"aes-128-ctr\",\"params\":{\"iv\":\""
            + hex.formatHex(iv)
            + "\"},\"message\":\""
            + hex.formatHex(message)
            + "\"}},\"path\":\"\",\"uuid\":\"9f75a3fa-1e5a-49f9-be3d-f5a19779c6fa\","
            + "\"version\":4}");
  }

  /** Keeps the data key it hands out, to check that the sealer wipes it. */
  private static final class RecordingBroker implements KeyReleaseBroker {
    private final KeyReleaseBroker delegate;
    // the data key array itself: DataKey refuses plaintext() once closed
    private byte[] dataKey;

    RecordingBroker(final KeyReleaseBroker delegate) {
      this.delegate = delegate;
    }

    @Override
    public KeyBundle.Provider provider() {
      return delegate.provider();
    }

    @Override
    public int expectedPlatform() {
      return delegate.expectedPlatform();
    }

    @Override
    public int expectedEvidenceType() {
      return delegate.expectedEvidenceType();
    }

    @Override
    public DataKey newDataKey() {
      final DataKey key = delegate.newDataKey();
      dataKey = key.plaintext();
      return key;
    }

    @Override
    public byte[] release(final KeyBundle.Dek dek, final Evidence evidence) {
      return delegate.release(dek, evidence);
    }

    @Override
    public void assertEvidenceRequired(final KeyBundle.Dek dek) {
      delegate.assertEvidenceRequired(dek);
    }

    @Override
    public void close() {
      delegate.close();
    }
  }
}
