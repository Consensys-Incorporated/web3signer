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
  /** BEACON_PROPOSER and BEACON_ATTESTER, which only the typed block and attestation sign. */
  private static final List<String> TYPED_DOMAINS = List.of("00000000", "01000000");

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
  void codesAreOneToThirteenAndRoundTrip() throws IOException {
    assertThat(SignType.values()).hasSize(13);
    for (final SignType type : SignType.values()) {
      assertThat(SignType.fromCode(type.code())).isSameAs(type);
    }
    assertThatThrownBy(() -> SignType.fromCode(0)).isInstanceOf(UnsupportedSignTypeException.class);
    assertThatThrownBy(() -> SignType.fromCode(14))
        .isInstanceOf(UnsupportedSignTypeException.class);
  }

  @Test
  void everyTypeIsFoundByItsDomainAndATypedDomainByNone() {
    for (final SignType type : SignType.values()) {
      assertThat(SignType.fromDomainType(type.domainType().clone())).isSameAs(type);
    }
    for (final String typedDomain : TYPED_DOMAINS) {
      assertThatThrownBy(() -> SignType.fromDomainType(HexFormat.of().parseHex(typedDomain)))
          .isInstanceOf(IllegalArgumentException.class)
          .hasMessage("No sign type for domain type 0x" + typedDomain);
    }
  }

  @Test
  void onlyDepositBuilderRequestAuthAndRegistrationUseTheGenesisDomain() {
    final List<SignType> genesis =
        List.of(SignType.DEPOSIT, SignType.BUILDER_REQUEST_AUTH, SignType.VALIDATOR_REGISTRATION);
    for (final SignType type : SignType.values()) {
      assertThat(type.genesisDomain()).as(type.name()).isEqualTo(genesis.contains(type));
    }
  }
}
