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
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

class SignTypeTest {
  /** BEACON_PROPOSER, BEACON_ATTESTER, APPLICATION_BUILDER and PROPOSER_PREFERENCES. */
  private static final List<String> TYPED_DOMAINS =
      List.of("00000000", "01000000", "00000001", "0d000000");

  @Test
  void noSignTypeReachesATypedDomain() {
    for (final SignType type : SignType.values()) {
      assertThat(HexFormat.of().formatHex(type.domainType()))
          .as(type.name())
          .isNotIn(TYPED_DOMAINS);
    }
  }

  @Test
  void noTwoTypesShareADomain() {
    for (final SignType a : SignType.values()) {
      for (final SignType b : SignType.values()) {
        if (a != b) {
          assertThat(Arrays.equals(a.domainType(), b.domainType())).as(a + " and " + b).isFalse();
        }
      }
    }
  }

  @Test
  void codesAreOneToTenAndRoundTrip() throws IOException {
    assertThat(SignType.values()).hasSize(10);
    for (final SignType type : SignType.values()) {
      assertThat(SignType.fromCode(type.code())).isSameAs(type);
    }
    assertThatThrownBy(() -> SignType.fromCode(0)).isInstanceOf(IOException.class);
    assertThatThrownBy(() -> SignType.fromCode(11)).isInstanceOf(IOException.class);
  }

  @Test
  void onlyDepositAndBuilderRequestAuthUseTheGenesisDomain() {
    for (final SignType type : SignType.values()) {
      assertThat(type.genesisDomain())
          .as(type.name())
          .isEqualTo(type == SignType.DEPOSIT || type == SignType.BUILDER_REQUEST_AUTH);
    }
    assertThat(SignType.VOLUNTARY_EXIT.requiredFlag()).isEqualTo(KeySettings.ALLOW_VOLUNTARY_EXITS);
    assertThat(SignType.DEPOSIT.requiredFlag()).isEqualTo(KeySettings.ALLOW_DEPOSITS);
    assertThat(SignType.RANDAO_REVEAL.requiredFlag()).isZero();
  }
}
