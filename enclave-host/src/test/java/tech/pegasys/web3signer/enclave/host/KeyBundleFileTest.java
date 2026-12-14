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

import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedTrust;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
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
          new SealedTrust(filled(12, 8), filled(16, 9), filled(300, 10)),
          List.of(
              new SealedKey(filled(48, 1), filled(12, 2), filled(48, 3)),
              new SealedKey(filled(48, 4), filled(12, 5), filled(48, 6))));

  private static final String KEY =
      "{\"pubkey\":\"0x"
          + "01".repeat(48)
          + "\",\"nonce\":\"0x"
          + "02".repeat(12)
          + "\",\"ciphertext\":\"0x"
          + "03".repeat(48)
          + "\"}";

  private static final String TRUST =
      "{\"certificate\":\"0x0a0b\",\"nonce\":\"0x"
          + "08".repeat(12)
          + "\",\"tag\":\"0x"
          + "09".repeat(16)
          + "\"}";

  private static String bundle(
      final String version, final String dek, final String keys, final String after) {
    return "{\"version\":"
        + version
        + ",\"dek\":"
        + dek
        + ",\"trust\":"
        + TRUST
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
  void theTrustCertificateRoundTripsBeforeTheKeys() {
    final String json = KeyBundleFile.toJson(BUNDLE);
    assertThat(json)
        .contains("\"version\" : 2")
        .contains("\"certificate\" : \"0x" + "0a".repeat(300) + "\"")
        .contains("\"nonce\" : \"0x" + "08".repeat(12) + "\"")
        .contains("\"tag\" : \"0x" + "09".repeat(16) + "\"");
    assertThat(json.indexOf("\"trust\""))
        .isBetween(json.indexOf("\"dek\""), json.indexOf("\"keys\""));
    assertThat(KeyBundleFile.fromJson(json).trust()).isEqualTo(BUNDLE.trust());
  }

  @Test
  void aVersion1BundleIsRefused() {
    final String json =
        "{\"version\":1,\"dek\":" + dek("\"dev\"", "{}", "0x010203") + ",\"keys\":[" + KEY + "]}";
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Unsupported key bundle version: 1");
  }

  @Test
  void aBundleWithoutATrustCertificateIsRefused() {
    final String json =
        bundle("2", dek("\"dev\"", "{}", "0x010203"), KEY, "").replace(",\"trust\":" + TRUST, "");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `trust`:");
  }

  @Test
  void aMalformedTrustEntryIsRefusedWithItsPath() {
    final String baseline = bundle("2", dek("\"dev\"", "{}", "0x010203"), KEY, "");
    assertThatThrownBy(
            () -> KeyBundleFile.fromJson(baseline.replace("\"0x" + "09".repeat(16), "\"0x0909")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Key bundle is not valid at `trust`: Sealed trust tag must be 16 bytes");
    assertThatThrownBy(
            () -> KeyBundleFile.fromJson(baseline.replace("\"0x" + "08".repeat(12), "\"0xzz")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `trust.nonce`: not hex");
    assertThatThrownBy(() -> KeyBundleFile.fromJson(baseline.replace("\"0x0a0b\"", "\"0x\"")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `trust`: Sealed trust certificate");
    assertThatThrownBy(
            () -> KeyBundleFile.fromJson(baseline.replace("\"certificate\":\"0x0a0b\",", "")))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `trust.certificate`:");
  }

  @Test
  void writeReplacesAnExistingBundle(@TempDir final Path dir) throws Exception {
    final Path file = dir.resolve("keys.bundle.json");
    KeyBundleFile.write(
        new KeyBundle(BUNDLE.dek(), BUNDLE.trust(), List.of(BUNDLE.keys().getFirst())), file);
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
            BUNDLE.trust(),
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
            + "\"encryptionContext\":{},\"wrapped\":\"0x010203\"},\"trust\":"
            + TRUST
            + ",\"keys\":[null]}";
    assertThatThrownBy(() -> KeyBundleFile.fromJson(json))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Key bundle is not valid at `keys.0`:");
  }

  @Test
  void missingKeysAreRefused() {
    final String json =
        "{\"version\":2,\"dek\":{\"provider\":\"dev\",\"keyId\":\"dev\","
            + "\"encryptionContext\":{},\"wrapped\":\"0x010203\"},\"trust\":"
            + TRUST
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
    assertThatThrownBy(
            () -> KeyBundleFile.fromJson("{\"version\":2,\"trust\":" + TRUST + ",\"keys\":[]}"))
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
            + ",\"trust\":"
            + TRUST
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
            BUNDLE.trust(),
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
