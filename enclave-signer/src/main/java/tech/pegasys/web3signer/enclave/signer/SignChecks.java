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

import tech.pegasys.web3signer.enclave.protocol.ByteVector;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.BeaconBlockHeader;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ValidatorRegistration;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;

import java.util.Optional;

/**
 * Checks a signing request against the settings sealed with its key: first the network, then what
 * the key allows. The signing root is checked after these, by the caller.
 */
final class SignChecks {
  private static final String OTHER_NETWORK = "the genesis validators root differs from the key's";
  private static final String NO_VOLUNTARY_EXITS = "voluntary exits are not allowed for this key";
  private static final String NO_DEPOSITS = "deposits are not allowed for this key";
  private static final String ANOTHER_KEY = "the registration is for another key";
  private static final String OTHER_FEE_RECIPIENT = "the fee recipient differs from the key's";

  /** The fixed reason the key may not sign {@code request}, or empty when it may. */
  Optional<String> refusal(final SignRequest request, final KeySettings settings) {
    final Optional<String> network = network(request, settings);
    return network.isPresent() ? network : allowed(request, settings);
  }

  private Optional<String> network(final SignRequest request, final KeySettings settings) {
    // genesis domains sign under a zero root, whatever the request carries
    return request.payload().genesisDomain()
            || request.genesisValidatorsRoot().equals(settings.genesisValidatorsRoot())
        ? Optional.empty()
        : Optional.of(OTHER_NETWORK);
  }

  private Optional<String> allowed(final SignRequest request, final KeySettings settings) {
    return switch (request.payload()) {
      case ObjectRoot p -> flag(p.type().requiredFlag(), settings);
      case ValidatorRegistration p ->
          !p.pubKey().equals(request.pubKey())
              ? Optional.of(ANOTHER_KEY)
              : feeRecipient(p.feeRecipient(), settings);
      case ProposerPreferences p -> feeRecipient(p.feeRecipient(), settings);
      case BeaconBlockHeader p -> Optional.empty();
      case AttestationData p -> Optional.empty();
    };
  }

  private Optional<String> flag(final int requiredFlag, final KeySettings settings) {
    if ((settings.flags() & requiredFlag) == requiredFlag) {
      return Optional.empty();
    }
    return switch (requiredFlag) {
      case KeySettings.ALLOW_VOLUNTARY_EXITS -> Optional.of(NO_VOLUNTARY_EXITS);
      case KeySettings.ALLOW_DEPOSITS -> Optional.of(NO_DEPOSITS);
      default -> throw new IllegalStateException("no refusal for flag " + requiredFlag);
    };
  }

  private Optional<String> feeRecipient(final ByteVector requested, final KeySettings settings) {
    return settings
        .pinnedFeeRecipient()
        .filter(pinned -> !pinned.equals(requested))
        .map(differs -> OTHER_FEE_RECIPIENT);
  }
}
