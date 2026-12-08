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
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.TestKeySettings;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class KeyBundleFileTest {

  private static byte[] filled(final int size, final int value) {
    final byte[] bytes = new byte[size];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  private static final KeyBundle BUNDLE =
      new KeyBundle(
          new KeyBundle.Dek(
              KeyBundle.Provider.AWS_KMS,
              "arn:aws:kms:us-east-1:111122223333:key/0b9c",
              Map.of("purpose", "web3signer-enclave-bls-keys"),
              filled(20, 7)),
          TestSealSettings.NETWORK,
          List.of(
              new SealedKey(filled(48, 1), filled(12, 2), filled(48, 3), TestKeySettings.DEFAULT),
              new SealedKey(filled(48, 4), filled(12, 5), filled(48, 6), TestKeySettings.DEFAULT)));

  private static final String KEY =
      "{\"pubkey\":\"0x"
          + "01".repeat(48)
          + "\",\"nonce\":\"0x"
          + "02".repeat(12)
          + "\",\"ciphertext\":\"0x"
          + "03".repeat(48)
          + "\",\"allow_voluntary_exits\":false,\"allow_deposits\":false}";

  private static final String NETWORK =
      "{\"genesis_validators_root\":\"0x"
          + "00".repeat(32)
          + "\",\"genesis_fork_version\":\"0x00000000\"}";

  private static String bundle(
      final String version, final String dek, final String keys, final String after) {
    return "{\"version\":"
        + version
        + ",\"dek\":"
        + dek
        + ",\"network\":"
        + NETWORK
        + ",\"keys\":["
        + keys
        + "]}"
        + after;
  }

  private static String dek(final String provider, final String context, final String wrapped) {
    return "{\"provider\":"
        + provider
        + ",\"keyId\":\"dev\",\"encryptionContext\":"
        + context
        + ",\"wrapped\":\""
        + wrapped
        + "\"}";
  }

  @Test
  void roundTripsThroughJsonAndFiles(@TempDir final Path dir) throws Exception {
    final String json = KeyBundleFile.toJson(BUNDLE);
    assertThat(json)
        .contains("\"provider\" : \"aws-kms\"")
        .contains("\"wrapped\" : \"0x" + "07".repeat(20) + "\"")
        .contains("\"pubkey\" : \"0x" + "01".repeat(48) + "\"")
        .contains("\"nonce\" : \"0x" + "02".repeat(12) + "\"");
    final KeyBundle parsed = KeyBundleFile.fromJson(json);
    assertThat(parsed).isEqualTo(BUNDLE);

    final Path file = dir.resolve("keys.bundle.json");
    KeyBundleFile.write(BUNDLE, file);
    assertThat(KeyBundleFile.read(file)).isEqualTo(BUNDLE);
    assertThat(dir.toFile().list()).containsExactly("keys.bundle.json");
  }

  @Test
  void v2RoundTripsTheSettingsOfEachKey() {
    final KeyBundle.Network network = new KeyBundle.Network(filled(32, 9), filled(4, 8));
    final KeyBundle bundle =
        new KeyBundle(
            BUNDLE.dek(),
            network,
            List.of(
                new SealedKey(
                    filled(48, 1),
                    filled(12, 2),
                    filled(48, 3),
                    KeySettings.of(filled(32, 9), filled(4, 8), true, false)),
                new SealedKey(
                    filled(48, 4),
                    filled(12, 5),
                    filled(48, 6),
                    KeySettings.of(filled(32, 9), filled(4, 8), false, true))));
    final String json = KeyBundleFile.toJson(bundle);
    assertThat(json)
        .contains("\"version\" : 2")
        .contains("\"genesis_validators_root\" : \"0x" + "09".repeat(32) + "\"")
        .contains("\"genesis_fork_version\" : \"0x08080808\"")
        .contains("\"allow_voluntary_exits\" : true")
        .contains("\"allow_deposits\" : true");
    assertThat(KeyBundleFile.fromJson(json)).isEqualTo(bundle);
  }

  @Test
  void v1IsRefusedWithSealAgainMessage() {
    assertThatThrownBy(() -> KeyBundleFile.fromJson("{\"version\":1,\"keys\":[]}"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(
            "Unsupported key bundle version: 1. Seal the keys again with this version of"
                + " web3signer.");
  }

  @Test
  void bundleWithEditedFlagsLoadsNoKey(@TempDir final Path dir) throws Exception {
    final List<BLSKeyPair> keys = FakeEnclaveSigner.randomKeys(3);
    final byte[] masterKey = new byte[32];
    new SecureRandom().nextBytes(masterKey);
    try (DevKeyReleaseBroker broker = new DevKeyReleaseBroker(masterKey);
        FakeEnclaveSigner enclave = new FakeEnclaveSigner();
        EnclaveClient client =
            EnclaveClient.create(enclave.address(), EnclaveClient.Options.DEFAULT)) {
      final Path file = dir.resolve("keys.bundle.json");
      KeyBundleFile.write(new KeySealer(broker).seal(keys, TestSealSettings.SETTINGS), file);
      // the operator, or anyone with the file, grants voluntary exits
      Files.writeString(
          file,
          Files.readString(file)
              .replace("\"allow_voluntary_exits\" : false", "\"allow_voluntary_exits\" : true"));

      final KeyProvisioner provisioner =
          new KeyProvisioner(
              broker,
              client,
              new KeyProvisioner.Options(
                  Duration.ZERO, EnclaveClient.DEFAULT_PROVISIONING_TIMEOUT, false, null));
      final KeyBundle edited = KeyBundleFile.read(file);

      // every entry's additional data differs from what it was sealed with
      assertThatThrownBy(() -> provisioner.provision(edited))
          .isInstanceOf(EnclaveHostException.class)
          .hasMessageContaining("rejected 3");
      assertThat(enclave.keyCount()).isZero();
    }
  }

  private static Arguments refused(
      final String description, final UnaryOperator<String> edit, final String startOfMessage) {
    return Arguments.of(description, edit, startOfMessage);
  }

  private static final String KEY_SCOPE = "Key bundle is not valid at `keys.0";
  private static final String NETWORK_SCOPE = "Key bundle is not valid at `network`";

  static Stream<Arguments> editedBundles() {
    return Stream.of(
        refused(
            "keys as a non-empty object",
            json -> json.replaceFirst("(?s)\"keys\"\\s*:\\s*\\[.*]", "\"keys\":{\"a\":1}"),
            "Key bundle is not valid at `keys`"),
        refused(
            "missing allow_voluntary_exits",
            json -> json.replaceFirst("\"allow_voluntary_exits\" : false,", ""),
            KEY_SCOPE),
        refused(
            "missing allow_deposits",
            json -> json.replaceFirst(",\\s*\"allow_deposits\" : false", ""),
            KEY_SCOPE),
        refused(
            "allow_deposits as a string",
            json ->
                json.replaceFirst("\"allow_deposits\" : false", "\"allow_deposits\" : \"false\""),
            "Key bundle is not valid at `keys.0.allow_deposits`"),
        refused(
            "allow_voluntary_exits as a number",
            json ->
                json.replaceFirst(
                    "\"allow_voluntary_exits\" : false", "\"allow_voluntary_exits\" : 1"),
            "Key bundle is not valid at `keys.0.allow_voluntary_exits`"),
        refused(
            "missing network",
            json -> json.replaceFirst("\"network\" : \\{[^}]*\\},", ""),
            NETWORK_SCOPE),
        refused(
            "genesis validators root of the wrong size",
            json ->
                json.replaceFirst(
                    "\"genesis_validators_root\" : \"0x00", "\"genesis_validators_root\" : \"0x"),
            NETWORK_SCOPE),
        refused(
            "genesis fork version of the wrong size",
            json ->
                json.replaceFirst(
                    "\"genesis_fork_version\" : \"0x0000", "\"genesis_fork_version\" : \"0x00"),
            NETWORK_SCOPE));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("editedBundles")
  void editedBundleIsRefused(
      final String description, final UnaryOperator<String> edit, final String startOfMessage) {
    final String json = edit.apply(KeyBundleFile.toJson(BUNDLE));
    assertThat(json).as("the edit applies").isNotEqualTo(KeyBundleFile.toJson(BUNDLE));
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .as(description)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith(startOfMessage);
  }

  @Test
  void writeReplacesAnExistingBundle(@TempDir final Path dir) throws Exception {
    final Path file = dir.resolve("keys.bundle.json");
    KeyBundleFile.write(
        new KeyBundle(BUNDLE.dek(), TestSealSettings.NETWORK, List.of(BUNDLE.keys().getFirst())),
        file);
    KeyBundleFile.write(BUNDLE, file);
    assertThat(KeyBundleFile.read(file)).isEqualTo(BUNDLE);
    assertThat(dir.toFile().list()).containsExactly("keys.bundle.json");
  }

  @Test
  void failedWriteLeavesTheTargetAndNoTempFile(@TempDir final Path dir) throws Exception {
    // a non-empty directory cannot be renamed over
    final Path target = Files.createDirectory(dir.resolve("keys.bundle.json"));
    Files.writeString(target.resolve("inside"), "kept");
    assertThatThrownBy(() -> KeyBundleFile.write(BUNDLE, target)).isInstanceOf(IOException.class);
    assertThat(Files.readString(target.resolve("inside"))).isEqualTo("kept");
    assertThat(dir.toFile().list()).containsExactly("keys.bundle.json");
  }

  @Test
  void everyTruncatedBundleIsRefused() {
    final String json = KeyBundleFile.toJson(BUNDLE);
    for (int length = 0; length < json.length(); length++) {
      final String partial = json.substring(0, length);
      assertThatThrownBy(() -> KeyBundleFile.fromJson(partial))
          .as("truncated to %d chars", length)
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  @Test
  void writeToARelativePath(@TempDir final Path dir) throws Exception {
    final Path file = Path.of("").toAbsolutePath().relativize(dir.resolve("keys.bundle.json"));
    KeyBundleFile.write(BUNDLE, file);
    assertThat(KeyBundleFile.read(file).keys()).hasSize(2);
  }

  @Test
  void readNamesTheFileWhenItsContentIsInvalid(@TempDir final Path dir) throws Exception {
    final Path file = Files.writeString(dir.resolve("keys.bundle.json"), "[]");
    assertThatThrownBy(() -> KeyBundleFile.read(file))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(file + ": Key bundle is not a JSON object");
  }

  @Test
  void readNamesTheFileWhenItIsNotUtf8(@TempDir final Path dir) throws Exception {
    final Path file = Files.write(dir.resolve("keys.bundle.json"), new byte[] {'{', (byte) 0xff});
    assertThatThrownBy(() -> KeyBundleFile.read(file))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(file + ": Key bundle is not valid UTF-8");
  }

  @Test
  void newBundleGetsTheDefaultPermissions(@TempDir final Path dir) throws Exception {
    assumeTrue(dir.getFileSystem().supportedFileAttributeViews().contains("posix"));
    final Path file = dir.resolve("keys.bundle.json");
    KeyBundleFile.write(BUNDLE, file);
    final Path reference = Files.createFile(dir.resolve("reference"));
    assertThat(Files.getPosixFilePermissions(file))
        .isEqualTo(Files.getPosixFilePermissions(reference));
  }

  @Test
  void encryptionContextIsWrittenSorted() {
    final KeyBundle bundle =
        new KeyBundle(
            new KeyBundle.Dek(
                KeyBundle.Provider.AWS_KMS,
                "arn:aws:kms:us-east-1:111122223333:key/0b9c",
                Map.of("d", "4", "b", "2", "e", "5", "a", "1", "c", "3"),
                filled(20, 7)),
            TestSealSettings.NETWORK,
            List.of());
    final String json = KeyBundleFile.toJson(bundle).replaceAll("\\s+", "");
    assertThat(json)
        .contains(
            "\"encryptionContext\":{\"a\":\"1\",\"b\":\"2\",\"c\":\"3\",\"d\":\"4\",\"e\":\"5\"}");
  }

  @Test
  void unknownVersionIsRefusedBeforeItsFieldsAreRead() {
    final String json = "{\"version\":3,\"dataKey\":{}}";
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Unsupported key bundle version: 3");
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "   ", "null", "[]", "\"x\"", "1"})
  void bundleThatIsNotAnObjectIsRefused(final String json) {
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Key bundle is not a JSON object");
  }

  @Test
  void missingVersionIsRefused() {
    final String json = KeyBundleFile.toJson(BUNDLE).replace("\"version\" : 2,", "");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Unsupported key bundle version: none");
  }

  @Test
  void malformedEntriesAreRefused() {
    final String json = KeyBundleFile.toJson(BUNDLE).replace("0x" + "05".repeat(12), "0x0505");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Key bundle is not valid at `keys.1`: nonce is 2 bytes, expected 12");
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "0X" + "01" + "01",
        "0x0",
        "0x" + "zz",
        "0x" + "0x01",
        "0x\u0660\u0661",
        "0x\uFF21\uFF22",
        "0x 01"
      })
  void badHexIsRefused(final String pubkey) {
    final String json = KeyBundleFile.toJson(BUNDLE).replace("0x" + "01".repeat(48), pubkey);
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(
            "Key bundle is not valid at `keys.0.pubkey`: not hex: expected pairs of 0-9, a-f or"
                + " A-F after an optional 0x");
  }

  @ParameterizedTest
  @ValueSource(strings = {"0x", ""})
  void hexIsReadLikeTheRestOfWeb3signer(final String prefix) {
    // as elsewhere in web3signer: the 0x is optional and either case is read
    final String json =
        KeyBundleFile.toJson(BUNDLE).replace("0x" + "04".repeat(48), prefix + "0A".repeat(48));
    assertThat(KeyBundleFile.fromJson(json).keys().get(1).pubKey()).containsOnly(0x0a);
  }

  @Test
  void missingDekFieldIsRefused() {
    final String json = KeyBundleFile.toJson(BUNDLE).replace("\"provider\" : \"aws-kms\",", "");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `dek.provider`:");
  }

  @Test
  void missingWrappedKeyIsRefused() {
    final String json =
        KeyBundleFile.toJson(BUNDLE).replaceAll(",\\s*\"wrapped\"\\s*:\\s*\"[^\"]*\"", "");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `dek.wrapped`:");
  }

  @Test
  void unknownFieldsAreIgnored() {
    final String json =
        KeyBundleFile.toJson(BUNDLE)
            .replaceFirst("\\{", "{ \"comment\" : \"x\",")
            .replace("\"provider\"", "\"extra\" : 1, \"provider\"");
    assertThat(KeyBundleFile.fromJson(json).dek()).isEqualTo(BUNDLE.dek());
  }

  @Test
  void wrappedKeyThatIsNotHexIsRefused() {
    final String json = KeyBundleFile.toJson(BUNDLE).replace("0x" + "07".repeat(20), "0x07zz");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `dek.wrapped`: not hex");
  }

  @Test
  void badHexNamesTheKeyAndField() {
    final String json =
        KeyBundleFile.toJson(BUNDLE).replace("0x" + "05".repeat(12), "0x" + "zz".repeat(12));
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `keys.1.nonce`: not hex");
  }

  @Test
  void wrappedKeyAsAnArrayOfNumbersIsRefused() {
    final String json =
        KeyBundleFile.toJson(BUNDLE).replace("\"0x" + "07".repeat(20) + "\"", "[1, 2, 3]");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `dek.wrapped`:");
  }

  @Test
  void nullKeyEntryIsRefused() {
    final String json =
        "{\"version\":2,\"dek\":{\"provider\":\"dev\",\"keyId\":\"dev\","
            + "\"encryptionContext\":{},\"wrapped\":\"0x010203\"},\"network\":"
            + NETWORK
            + ",\"keys\":[null]}";
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `keys.0`:");
  }

  @Test
  void missingKeysAreRefused() {
    final String json =
        "{\"version\":2,\"dek\":{\"provider\":\"dev\",\"keyId\":\"dev\","
            + "\"encryptionContext\":{},\"wrapped\":\"0x010203\"},\"network\":"
            + NETWORK
            + "}";
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `keys`:");
  }

  @Test
  void strictBaselineIsAccepted() {
    final KeyBundle parsed =
        KeyBundleFile.fromJson(bundle("2", dek("\"dev\"", "{}", "0x010203"), KEY, ""));
    assertThat(parsed.dek().encryptionContext()).isEmpty();
    assertThat(parsed.keys()).hasSize(1);
  }

  @ParameterizedTest(name = "{0}")
  @CsvSource(
      delimiter = '|',
      value = {
        "version as a string | \"1\" | \"dev\" | {} | 0x010203 | Unsupported key bundle version: not an integer",
        "version true | true | \"dev\" | {} | 0x010203 | Unsupported key bundle version: not an integer",
        "version 1.9 | 1.9 | \"dev\" | {} | 0x010203 | Unsupported key bundle version: not an integer",
        "version 1.0 | 1.0 | \"dev\" | {} | 0x010203 | Unsupported key bundle version: not an integer",
        "version null | null | \"dev\" | {} | 0x010203 | Unsupported key bundle version: not an integer",
        "provider null | 2 | null | {} | 0x010203"
            + " | Key bundle is not valid at `dek.provider`: missing, null or of the wrong type",
        "unknown provider | 2 | \"bogus\" | {} | 0x010203 | Unknown key bundle provider: expected",
        "empty wrapped key | 2 | \"dev\" | {} | '' | The wrapped data key is empty",
        "dev with a context | 2 | \"dev\" | {\"a\":\"b\"} | 0x010203"
            + " | A dev data key needs keyId dev and an empty encryption context",
        "context as an array | 2 | \"dev\" | [\"a\"] | 0x010203"
            + " | Key bundle is not valid at `dek.encryptionContext`: missing, null or of the wrong type",
        "context as a string | 2 | \"dev\" | \"a\" | 0x010203"
            + " | Key bundle is not valid at `dek.encryptionContext`: missing, null or of the wrong type",
        "context object value | 2 | \"dev\" | {\"a\":{}} | 0x010203"
            + " | Key bundle is not valid at `dek.encryptionContext.?`: missing, null or of the wrong type",
        "context number value | 2 | \"dev\" | {\"a\":12} | 0x010203"
            + " | Key bundle is not valid at `dek.encryptionContext.?`: missing, null or of the wrong type",
        "context null value | 2 | \"dev\" | {\"a\":null} | 0x010203"
            + " | Key bundle is not valid at `dek.encryptionContext.?`: missing, null or of the wrong type",
      })
  void looseFieldsAreRefused(
      final String name,
      final String version,
      final String provider,
      final String context,
      final String wrapped,
      final String message) {
    final String json = bundle(version, dek(provider, context, wrapped), KEY, "");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .as(name)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith(message);
  }

  @Test
  void missingEncryptionContextIsRefused() {
    final String json =
        KeyBundleFile.toJson(BUNDLE).replaceAll("\"encryptionContext\" : \\{[^}]*},", "");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `dek.encryptionContext`:");
  }

  @Test
  void dekThatIsNotAnObjectIsRefused() {
    assertThatThrownBy(() -> KeyBundleFile.fromJson(bundle("2", "\"dev\"", KEY, "")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `dek`:");
  }

  @Test
  void missingDekIsRefused() {
    assertThatThrownBy(() -> KeyBundleFile.fromJson("{\"version\":2,\"keys\":[]}"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `dek`:");
  }

  @Test
  void nullDekIsRefused() {
    assertThatThrownBy(() -> KeyBundleFile.fromJson(bundle("2", "null", KEY, "")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `dek`:");
  }

  @Test
  void nullKeysAreRefused() {
    final String json =
        "{\"version\":2,\"dek\":"
            + dek("\"dev\"", "{}", "0x010203")
            + ",\"network\":"
            + NETWORK
            + ",\"keys\":null}";
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `keys`:");
  }

  @Test
  void duplicateFieldsAreRefused() {
    final String json =
        bundle("2", dek("\"aws-kms\",\"provider\":\"dev\"", "{}", "0x010203"), KEY, "");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at line 1, column ")
        .hasMessageEndingWith(": " + TWICE);
  }

  @Test
  void trailingContentIsRefused() {
    final String json = bundle("2", dek("\"dev\"", "{}", "0x010203"), KEY, " {");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at line 1, column ")
        .hasMessageEndingWith(": " + TWICE);
  }

  @Test
  void duplicatePublicKeysAreRefused() {
    final String json = bundle("2", dek("\"dev\"", "{}", "0x010203"), KEY + "," + KEY, "");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Key bundle holds public key 0x" + "01".repeat(48) + " more than once");
  }

  private static final String WRONG_TYPE = "missing, null or of the wrong type";
  private static final String TWICE = "a field given twice, or content after the bundle";

  private static final String BASELINE = bundle("2", dek("\"dev\"", "{}", "0x010203"), KEY, "");

  static Stream<Arguments> otherLooseInput() {
    return Stream.of(
        refused(
            "provider as a float",
            "\"provider\":\"dev\"",
            "\"provider\":1.5",
            "`dek.provider`",
            WRONG_TYPE),
        refused(
            "provider as a boolean",
            "\"provider\":\"dev\"",
            "\"provider\":true",
            "`dek.provider`",
            WRONG_TYPE),
        refused("keyId missing", "\"keyId\":\"dev\",", "", "`dek.keyId`", WRONG_TYPE),
        refused("keyId null", "\"keyId\":\"dev\"", "\"keyId\":null", "`dek.keyId`", WRONG_TYPE),
        refused("keyId as a number", "\"keyId\":\"dev\"", "\"keyId\":7", "`dek.keyId`", WRONG_TYPE),
        refused(
            "pubkey null",
            "\"pubkey\":\"0x" + "01".repeat(48) + "\"",
            "\"pubkey\":null",
            "`keys.0.pubkey`",
            WRONG_TYPE),
        refused(
            "nonce null",
            "\"nonce\":\"0x" + "02".repeat(12) + "\"",
            "\"nonce\":null",
            "`keys.0.nonce`",
            WRONG_TYPE),
        refused(
            "ciphertext null",
            "\"ciphertext\":\"0x" + "03".repeat(48) + "\"",
            "\"ciphertext\":null",
            "`keys.0.ciphertext`",
            WRONG_TYPE),
        refused("keys as an object", "\"keys\":[" + KEY + "]", "\"keys\":{}", "`keys`", WRONG_TYPE),
        refused(
            "keys as a string", "\"keys\":[" + KEY + "]", "\"keys\":\"\"", "`keys`", WRONG_TYPE),
        refused(
            "duplicate top-level field",
            "{\"version\":2,",
            "{\"version\":2,\"version\":2,",
            "line 1",
            TWICE),
        refused(
            "duplicate context field",
            "\"encryptionContext\":{}",
            "\"encryptionContext\":{\"a\":\"b\",\"a\":\"c\"}",
            "line 1",
            TWICE));
  }

  private static Arguments refused(
      final String name,
      final String from,
      final String to,
      final String where,
      final String what) {
    assertThat(BASELINE).contains(from);
    return Arguments.of(
        name, BASELINE.replace(from, to), "Key bundle is not valid at " + where, ": " + what);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("otherLooseInput")
  void otherLooseInputIsRefused(
      final String name, final String json, final String prefix, final String suffix) {
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .as(name)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith(prefix)
        .hasMessageEndingWith(suffix);
  }

  @Test
  void writesAsciiSoAnyStringReadsBack(@TempDir final Path dir) throws Exception {
    final KeyBundle bundle =
        new KeyBundle(
            new KeyBundle.Dek(
                KeyBundle.Provider.AWS_KMS,
                "arn:aws:kms:us-east-1:111122223333:key/0b9c",
                Map.of("note", "caf\u00e9", "lone", "x\ud800y"),
                filled(20, 7)),
            TestSealSettings.NETWORK,
            BUNDLE.keys());
    final Path file = dir.resolve("keys.bundle.json");
    KeyBundleFile.write(bundle, file);
    final byte[] written = Files.readAllBytes(file);
    for (final byte b : written) {
      assertThat(b & 0xff).isLessThan(0x80);
    }
    assertThat(KeyBundleFile.read(file)).isEqualTo(bundle);
  }

  private static final String SECRET = "deadbeefsecretdeadbeefsecret";

  static Stream<Arguments> filesWithASecret() {
    return Stream.of(
        Arguments.of("a bare token", SECRET),
        Arguments.of("a token after a line", "{\n" + SECRET),
        Arguments.of("a string", "\"" + SECRET + "\""),
        Arguments.of("as the version", bundle("\"" + SECRET + "\"", "{}", "", "")),
        Arguments.of(
            "as the provider", bundle("2", dek("\"" + SECRET + "\"", "{}", "0x01"), "", "")),
        Arguments.of("as hex", bundle("2", dek("\"dev\"", "{}", SECRET), "", "")),
        Arguments.of(
            "as a context key",
            bundle("2", dek("\"dev\"", "{\"" + SECRET + "\":1}", "0x01"), "", "")),
        Arguments.of(
            "as a field given twice",
            bundle(
                "2",
                dek("\"dev\"", "{\"" + SECRET + "\":\"a\",\"" + SECRET + "\":\"b\"}", "0x01"),
                "",
                "")),
        Arguments.of("after the bundle", BASELINE + " " + SECRET));
  }

  /** A key or password file installed as the bundle by mistake must not reach the logs. */
  @ParameterizedTest(name = "{0}")
  @MethodSource("filesWithASecret")
  void errorsQuoteNothingFromTheFile(
      final String name, final String content, @TempDir final Path dir) throws Exception {
    final Path file = Files.writeString(dir.resolve("keys.bundle.json"), content);
    final Throwable thrown = catchThrowable(() -> KeyBundleFile.read(file));
    assertThat(thrown).as(name).isInstanceOf(IllegalArgumentException.class);
    for (Throwable t = thrown; t != null; t = t.getCause()) {
      assertThat(t.getMessage()).as(name).doesNotContain(SECRET).doesNotContain("deadbeef");
    }
  }

  @Test
  void aFileThatIsNotJsonGivesWhereAndWhatOnly(@TempDir final Path dir) throws Exception {
    final Path file = Files.writeString(dir.resolve("keys.bundle.json"), "{\n  " + SECRET);
    assertThatThrownBy(() -> KeyBundleFile.read(file))
        .hasMessage(file + ": Key bundle is not valid at line 2, column 3: not well-formed JSON")
        .rootCause()
        .hasMessage("Key bundle is not valid at line 2, column 3: not well-formed JSON");
  }
}
