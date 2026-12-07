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
package tech.pegasys.web3signer.enclave.protocol;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.Arrays;

import org.junit.jupiter.api.Test;

class KeySettingsTest {

  private static byte[] filled(final int size, final int value) {
    final byte[] bytes = new byte[size];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  private static KeySettings settings() {
    return KeySettings.of(filled(32, 1), filled(4, 2), true, false, filled(20, 3));
  }

  @Test
  void roundTrips() throws IOException {
    final byte[] encoded = settings().encode();

    assertThat(encoded).hasSize(Protocol.KEY_SETTINGS_SIZE);
    assertThat(KeySettings.decode(encoded)).isEqualTo(settings());
    assertThat(KeySettings.decode(TestKeySettings.DEFAULT.encode()))
        .isEqualTo(TestKeySettings.DEFAULT);
  }

  @Test
  void flagsAndFeeRecipientAreReadable() {
    final KeySettings s = settings();
    assertThat(s.allowsVoluntaryExits()).isTrue();
    assertThat(s.allowsDeposits()).isFalse();
    assertThat(s.feeRecipient()).hasValue(filled(20, 3));
    assertThat(TestKeySettings.DEFAULT.feeRecipient()).isEmpty();
    assertThat(KeySettings.of(new byte[32], new byte[4], false, true, null).allowsDeposits())
        .isTrue();
  }

  @Test
  void unknownFlagBitIsRefused() {
    final byte[] encoded = settings().encode();
    encoded[36] = 8;

    assertThatThrownBy(() -> KeySettings.decode(encoded)).isInstanceOf(IOException.class);
    assertThatThrownBy(() -> new KeySettings(new byte[32], new byte[4], 8, new byte[20]))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void feeRecipientWithoutFlagIsRefused() {
    final byte[] encoded = TestKeySettings.DEFAULT.encode();
    encoded[37] = 1;

    assertThatThrownBy(() -> KeySettings.decode(encoded)).isInstanceOf(IOException.class);
    assertThatThrownBy(() -> new KeySettings(new byte[32], new byte[4], 0, filled(20, 1)))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void wrongLengthIsRefused() {
    assertThatThrownBy(() -> KeySettings.decode(new byte[56])).isInstanceOf(IOException.class);
    assertThatThrownBy(() -> KeySettings.decode(new byte[58])).isInstanceOf(IOException.class);
  }

  @Test
  void additionalDataIsPubkeyThenSettings() {
    final byte[] pubKey = filled(48, 9);

    final byte[] data = settings().additionalData(pubKey);

    assertThat(data).hasSize(105);
    assertThat(Arrays.copyOf(data, 48)).isEqualTo(pubKey);
    assertThat(Arrays.copyOfRange(data, 48, 105)).isEqualTo(settings().encode());
  }

  @Test
  void copiesItsArraysInAndOut() {
    final byte[] root = new byte[32];
    final KeySettings s = KeySettings.of(root, new byte[4], false, false, null);
    root[0] = 1;
    s.genesisValidatorsRoot()[1] = 1;

    assertThat(s.genesisValidatorsRoot()).containsOnly(0);
  }

  @Test
  void equalityComparesByContent() {
    assertThat(settings()).isEqualTo(settings()).hasSameHashCodeAs(settings());
    assertThat(settings()).isNotEqualTo(TestKeySettings.DEFAULT);
  }
}
