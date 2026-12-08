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
package tech.pegasys.web3signer.enclave.signer;

import static org.assertj.core.api.Assertions.assertThat;

import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.SignType;
import tech.pegasys.web3signer.enclave.protocol.TestSignRequests;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

class SignChecksTest {
  private static final String OTHER_NETWORK = "the genesis validators root differs from the key's";
  private static final String NO_EXITS = "voluntary exits are not allowed for this key";
  private static final String NO_DEPOSITS = "deposits are not allowed for this key";

  private static final byte[] PUBKEY = TestEnvelopes.randomBytes(48);
  private static final byte[] GVR = TestEnvelopes.randomBytes(32);
  private static final byte[] GENESIS_FORK = {0, 0, 0, 1};

  private final SignChecks checks = new SignChecks();

  private static KeySettings settings(final boolean exits, final boolean deposits) {
    return KeySettings.of(GVR, GENESIS_FORK, exits, deposits);
  }

  private static KeySettings otherNetwork(final KeySettings settings) {
    return KeySettings.of(
        TestEnvelopes.randomBytes(32),
        settings.genesisForkVersion(),
        settings.allowsVoluntaryExits(),
        settings.allowsDeposits());
  }

  @Test
  void otherGenesisValidatorsRootIsNotAllowed() {
    final KeySettings key = settings(true, true);
    // the requests carry the root of another network
    final KeySettings other = otherNetwork(key);
    for (final var request :
        List.of(
            TestSignRequests.block(PUBKEY, other),
            TestSignRequests.attestation(PUBKEY, other),
            TestSignRequests.objectRoot(PUBKEY, SignType.PROPOSER_PREFERENCES, other),
            TestSignRequests.objectRoot(PUBKEY, SignType.RANDAO_REVEAL, other),
            TestSignRequests.objectRoot(PUBKEY, SignType.VOLUNTARY_EXIT, other))) {
      assertThat(checks.refusal(request, key)).contains(OTHER_NETWORK);
      assertThat(checks.refusal(request, other)).isEmpty();
    }
  }

  @Test
  void theNetworkIsCheckedBeforeTheFlags() {
    final KeySettings key = settings(false, false);
    final KeySettings other = otherNetwork(key);
    assertThat(
            checks.refusal(
                TestSignRequests.objectRoot(PUBKEY, SignType.VOLUNTARY_EXIT, other), key))
        .contains(OTHER_NETWORK);
  }

  @Test
  void genesisDomainMessagesSkipTheNetworkCheck() {
    final KeySettings key = settings(false, true);
    final KeySettings other = otherNetwork(key);
    assertThat(checks.refusal(TestSignRequests.objectRoot(PUBKEY, SignType.DEPOSIT, other), key))
        .isEmpty();
    assertThat(
            checks.refusal(
                TestSignRequests.objectRoot(PUBKEY, SignType.BUILDER_REQUEST_AUTH, other), key))
        .isEmpty();
    assertThat(
            checks.refusal(
                TestSignRequests.objectRoot(PUBKEY, SignType.VALIDATOR_REGISTRATION, other), key))
        .isEmpty();
  }

  @Test
  void exitNeedsTheExitsFlag() {
    final KeySettings without = settings(false, true);
    final KeySettings with = settings(true, false);
    assertThat(
            checks.refusal(
                TestSignRequests.objectRoot(PUBKEY, SignType.VOLUNTARY_EXIT, without), without))
        .contains(NO_EXITS);
    assertThat(
            checks.refusal(
                TestSignRequests.objectRoot(PUBKEY, SignType.VOLUNTARY_EXIT, with), with))
        .isEmpty();
  }

  @Test
  void depositNeedsTheDepositsFlag() {
    final KeySettings without = settings(true, false);
    final KeySettings with = settings(false, true);
    assertThat(
            checks.refusal(TestSignRequests.objectRoot(PUBKEY, SignType.DEPOSIT, without), without))
        .contains(NO_DEPOSITS);
    assertThat(checks.refusal(TestSignRequests.objectRoot(PUBKEY, SignType.DEPOSIT, with), with))
        .isEmpty();
  }

  @Test
  void onlyExitsAndDepositsAreRefusedWithoutTheirFlags() {
    final KeySettings none = settings(false, false);
    for (final SignType type : SignType.values()) {
      final Optional<String> refusal =
          checks.refusal(TestSignRequests.objectRoot(PUBKEY, type, none), none);
      assertThat(refusal)
          .as(type.name())
          .isEqualTo(
              switch (type) {
                case VOLUNTARY_EXIT -> Optional.of(NO_EXITS);
                case DEPOSIT -> Optional.of(NO_DEPOSITS);
                default -> Optional.empty();
              });
    }
    assertThat(checks.refusal(TestSignRequests.block(PUBKEY, none), none)).isEmpty();
    assertThat(checks.refusal(TestSignRequests.attestation(PUBKEY, none), none)).isEmpty();
  }
}
