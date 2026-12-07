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
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

class SignTypeTest {
  /** BEACON_PROPOSER and BEACON_ATTESTER, which only the typed block and attestation sign. */
  private static final List<String> TYPED_DOMAINS = List.of("00000000", "01000000");

  @Test
  void noSignTypeReachesATypedDomain() {
    for (final SignType type : SignType.values()) {
      assertThat(HexFormat.of().formatHex(type.domainType().toArray()))
          .as(type.name())
          .isNotIn(TYPED_DOMAINS);
    }
  }

  @Test
  void noTwoTypesShareADomain() {
    for (final SignType a : SignType.values()) {
      for (final SignType b : SignType.values()) {
        if (a != b) {
          assertThat(a.domainType().equals(b.domainType())).as(a + " and " + b).isFalse();
        }
      }
    }
  }

  @Test
  void codesAreOneToTwelveAndRoundTrip() throws IOException {
    assertThat(SignType.values()).hasSize(12);
    for (final SignType type : SignType.values()) {
      assertThat(SignType.fromCode(type.code())).isSameAs(type);
    }
    assertThatThrownBy(() -> SignType.fromCode(0)).isInstanceOf(IOException.class);
    assertThatThrownBy(() -> SignType.fromCode(13)).isInstanceOf(IOException.class);
  }

  @Test
  void onlyDepositBuilderRequestAuthAndRegistrationUseTheGenesisDomain() {
    final List<SignType> genesis =
        List.of(SignType.DEPOSIT, SignType.BUILDER_REQUEST_AUTH, SignType.VALIDATOR_REGISTRATION);
    for (final SignType type : SignType.values()) {
      assertThat(type.genesisDomain()).as(type.name()).isEqualTo(genesis.contains(type));
    }
    assertThat(SignType.VOLUNTARY_EXIT.requiredFlag()).isEqualTo(KeySettings.ALLOW_VOLUNTARY_EXITS);
    assertThat(SignType.DEPOSIT.requiredFlag()).isEqualTo(KeySettings.ALLOW_DEPOSITS);
    assertThat(SignType.RANDAO_REVEAL.requiredFlag()).isZero();
    assertThat(SignType.VALIDATOR_REGISTRATION.requiredFlag()).isZero();
    assertThat(SignType.PROPOSER_PREFERENCES.requiredFlag()).isZero();
  }
}
