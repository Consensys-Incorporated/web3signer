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

import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.protocol.TestKeySettings;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class KeyBundleTest {
  private static final String KEY_ARN = "arn:aws:kms:us-east-1:111122223333:key/0b9c";
  private static final KeyBundle.Dek DEK =
      new KeyBundle.Dek(KeyBundle.Provider.AWS_KMS, KEY_ARN, Map.of("a", "b"), filled(20, 7));

  private static byte[] filled(final int size, final int value) {
    final byte[] bytes = new byte[size];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  private static SealedKey sealedKey(final int pubKeyFill) {
    return new SealedKey(
        filled(48, pubKeyFill), filled(12, 2), filled(48, 3), TestKeySettings.DEFAULT);
  }

  @Test
  void needsADek() {
    assertThatThrownBy(() -> new KeyBundle(null, TestSealSettings.NETWORK, List.of()))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("dek");
  }

  @Test
  void refusesTheSamePublicKeyTwice() {
    assertThatThrownBy(
            () ->
                new KeyBundle(
                    DEK,
                    TestSealSettings.NETWORK,
                    List.of(sealedKey(1), sealedKey(4), sealedKey(1))))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Key bundle holds public key 0x" + "01".repeat(48) + " more than once");
  }

  @Test
  void refusesAKeySealedForAnotherNetwork() {
    final KeyBundle.Network other = new KeyBundle.Network(filled(32, 1), new byte[4]);
    assertThatThrownBy(() -> new KeyBundle(DEK, other, List.of(sealedKey(1))))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("sealed for another network");
    final KeyBundle.Network otherFork = new KeyBundle.Network(new byte[32], filled(4, 1));
    assertThatThrownBy(() -> new KeyBundle(DEK, otherFork, List.of(sealedKey(1))))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void networkComparesByContentAndCopiesItsArrays() {
    final byte[] root = filled(32, 5);
    final KeyBundle.Network network = new KeyBundle.Network(root, filled(4, 6));
    root[0] = 0;
    assertThat(network).isEqualTo(new KeyBundle.Network(filled(32, 5), filled(4, 6)));
    assertThat(network.hashCode())
        .isEqualTo(new KeyBundle.Network(filled(32, 5), filled(4, 6)).hashCode());
    assertThat(network).isNotEqualTo(new KeyBundle.Network(filled(32, 5), filled(4, 7)));
  }

  @Test
  void allowsNoKeys() {
    assertThat(new KeyBundle(DEK, TestSealSettings.NETWORK, List.of()).keys()).isEmpty();
  }

  @Test
  void dekNeedsAProviderAndKeyId() {
    assertThatThrownBy(() -> new KeyBundle.Dek(null, "dev", Map.of(), new byte[] {1}))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("provider");
    assertThatThrownBy(
            () -> new KeyBundle.Dek(KeyBundle.Provider.DEV, null, Map.of(), new byte[] {1}))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("keyId");
  }

  @Test
  void providerIsFoundByItsNameInTheFile() {
    assertThat(KeyBundle.Provider.fromId("aws-kms")).isEqualTo(KeyBundle.Provider.AWS_KMS);
    assertThat(KeyBundle.Provider.fromId("dev")).isEqualTo(KeyBundle.Provider.DEV);
  }

  @Test
  void providerRefusesAnUnknownName() {
    assertThatThrownBy(() -> KeyBundle.Provider.fromId("bogus"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Unknown key bundle provider: bogus");
    assertThatThrownBy(() -> KeyBundle.Provider.fromId("AWS_KMS"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void devDekNeedsTheDevKeyIdAndNoContext() {
    assertThat(new KeyBundle.Dek(KeyBundle.Provider.DEV, "dev", Map.of(), new byte[] {1}).keyId())
        .isEqualTo("dev");
    assertThatThrownBy(
            () -> new KeyBundle.Dek(KeyBundle.Provider.DEV, KEY_ARN, Map.of(), new byte[] {1}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("A dev data key needs keyId dev and an empty encryption context");
    assertThatThrownBy(
            () ->
                new KeyBundle.Dek(KeyBundle.Provider.DEV, "dev", Map.of("a", "b"), new byte[] {1}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("A dev data key needs keyId dev and an empty encryption context");
  }

  @Test
  void dekRefusesAnEmptyWrappedKey() {
    assertThatThrownBy(
            () -> new KeyBundle.Dek(KeyBundle.Provider.DEV, "dev", Map.of(), new byte[0]))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("The wrapped data key is empty");
  }

  @Test
  void dekEqualityComparesTheWrappedKeyByContent() {
    final KeyBundle.Dek same =
        new KeyBundle.Dek(DEK.provider(), DEK.keyId(), DEK.encryptionContext(), DEK.wrapped());
    assertThat(same).isEqualTo(DEK).hasSameHashCodeAs(DEK);
    assertThat(
            new KeyBundle.Dek(DEK.provider(), DEK.keyId(), DEK.encryptionContext(), filled(20, 8)))
        .isNotEqualTo(DEK);
    assertThat(new KeyBundle.Dek(DEK.provider(), DEK.keyId(), Map.of(), DEK.wrapped()))
        .isNotEqualTo(DEK);
  }

  @Test
  void wrappedKeyCannotBeChangedThroughTheRecord() {
    DEK.wrapped()[0] = 0;
    assertThat(DEK.wrapped()).containsOnly(7);
  }

  @Test
  void changingTheArgumentsLeavesTheRecordUnchanged() {
    final byte[] wrapped = filled(20, 7);
    final Map<String, String> context = new HashMap<>(Map.of("a", "b"));
    final List<SealedKey> keys = new ArrayList<>(List.of(sealedKey(1)));
    final KeyBundle bundle =
        new KeyBundle(
            new KeyBundle.Dek(KeyBundle.Provider.AWS_KMS, KEY_ARN, context, wrapped),
            TestSealSettings.NETWORK,
            keys);

    wrapped[0] = 0;
    context.put("c", "d");
    keys.add(sealedKey(4));

    assertThat(bundle.dek()).isEqualTo(DEK);
    assertThat(bundle.keys()).hasSize(1);
  }

  @Test
  void changingASealedKeysArraysCannotSlipADuplicateIn() {
    final byte[] pubKey = filled(48, 4);
    final KeyBundle bundle =
        new KeyBundle(
            DEK,
            TestSealSettings.NETWORK,
            List.of(
                sealedKey(1),
                new SealedKey(pubKey, filled(12, 2), filled(48, 3), TestKeySettings.DEFAULT)));

    Arrays.fill(pubKey, (byte) 1);
    final byte[] fromBundle = bundle.keys().get(1).pubKey();
    Arrays.fill(fromBundle, (byte) 1);

    assertThat(bundle.keys().get(1).pubKey()).containsOnly(4);
    assertThat(KeyBundleFile.fromJson(KeyBundleFile.toJson(bundle))).isEqualTo(bundle);
  }

  @Test
  void bundlesWithTheSameContentAreEqual() {
    assertThat(new KeyBundle(DEK, TestSealSettings.NETWORK, List.of(sealedKey(1), sealedKey(4))))
        .isEqualTo(
            new KeyBundle(DEK, TestSealSettings.NETWORK, List.of(sealedKey(1), sealedKey(4))));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "",
        "alias/test",
        "foo:aws:kms:us-east-1:111122223333:key/k",
        "arn::kms:us-east-1:111122223333:key/k",
        "arn:aws:s3:us-east-1:111122223333:key/k",
        "arn:aws:kms::111122223333:key/k",
        "arn:aws:kms:us east-1:111122223333:key/k",
        "arn:aws:kms:us-east-1:1111:key/k",
        "arn:aws:kms:us-east-1:111122223333:alias/k",
        "arn:aws:kms:us-east-1:111122223333:key/",
        "arn:aws:kms:us-east-1:111122223333:key/k\n",
        "x arn:aws:kms:us-east-1:111122223333:key/k",
        "arn:aws:kms:us-east-1:111122223333:key/k x"
      })
  void awsKmsDekNeedsAKeyArn(final String keyId) {
    assertThatThrownBy(
            () -> new KeyBundle.Dek(KeyBundle.Provider.AWS_KMS, keyId, Map.of(), new byte[] {1}))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("An aws-kms data key needs a KMS key ARN, not " + KeyBundle.shown(keyId));
  }

  @Test
  void dekToStringShowsTheWrappedKeyAsHex() {
    assertThat(new KeyBundle.Dek(KeyBundle.Provider.AWS_KMS, KEY_ARN, Map.of(), new byte[] {1, 2}))
        .hasToString(
            "Dek[provider=aws-kms, keyId=" + KEY_ARN + ", encryptionContext={}, wrapped=0x0102]");
  }

  @Test
  void nullFieldsAreNamed() {
    assertThatThrownBy(() -> new KeyBundle.Dek(KeyBundle.Provider.DEV, "dev", null, new byte[] {1}))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("encryptionContext");
    assertThatThrownBy(() -> new KeyBundle.Dek(KeyBundle.Provider.DEV, "dev", Map.of(), null))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("wrapped");
    assertThatThrownBy(() -> new KeyBundle(DEK, TestSealSettings.NETWORK, null))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("keys");
    assertThatThrownBy(() -> new KeyReleaseBroker.DataKey(null, DEK))
        .isInstanceOf(NullPointerException.class)
        .hasMessage("plaintext");
  }

  @Test
  void shownEscapesAndShortens() {
    assertThat(KeyBundle.shown("arn:aws:kms:x")).isEqualTo("arn:aws:kms:x");
    assertThat(KeyBundle.shown("a\nFAKE\u2028b\u00e9")).isEqualTo("a\\u000aFAKE\\u2028b\\u00e9");
    assertThat(KeyBundle.shown("x".repeat(100))).isEqualTo("x".repeat(64) + "...");
    assertThat(KeyBundle.shown("x".repeat(64))).isEqualTo("x".repeat(64));
  }

  @Test
  void untrustedValuesInErrorsAreEscaped() {
    assertThatThrownBy(() -> KeyBundle.Provider.fromId("dev\nINFO forged"))
        .hasMessage("Unknown key bundle provider: dev\\u000aINFO forged");
    assertThatThrownBy(
            () ->
                new KeyBundle.Dek(
                    KeyBundle.Provider.AWS_KMS, "k".repeat(1000), Map.of(), new byte[] {1}))
        .hasMessage("An aws-kms data key needs a KMS key ARN, not " + "k".repeat(64) + "...");
  }
}
