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

import tech.pegasys.web3signer.enclave.protocol.Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Containers.BeaconBlockHeader;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.SignType;

import java.util.Arrays;
import java.util.Optional;

/**
 * Checks a signing request against the settings sealed with its key: first the network, then what
 * the key allows. The signing root is checked after these, by the caller.
 */
final class SignChecks {
  private static final String OTHER_NETWORK = "the genesis validators root differs from the key's";
  private static final String NO_VOLUNTARY_EXITS = "voluntary exits are not allowed for this key";
  private static final String NO_DEPOSITS = "deposits are not allowed for this key";

  /** The fixed reason the key may not sign {@code request}, or empty when it may. */
  Optional<String> refusal(final SignRequest request, final KeySettings settings) {
    final Optional<String> network = network(request, settings);
    return network.isPresent() ? network : allowed(request, settings);
  }

  private Optional<String> network(final SignRequest request, final KeySettings settings) {
    // genesis domains sign under a zero root, whatever the request carries
    return request.genesisDomain()
            || Arrays.equals(request.genesisValidatorsRoot(), settings.genesisValidatorsRoot())
        ? Optional.empty()
        : Optional.of(OTHER_NETWORK);
  }

  private Optional<String> allowed(final SignRequest request, final KeySettings settings) {
    return switch (request.payload()) {
      case ObjectRoot p
          when p.type() == SignType.VOLUNTARY_EXIT && !settings.allowsVoluntaryExits() ->
          Optional.of(NO_VOLUNTARY_EXITS);
      case ObjectRoot p when p.type() == SignType.DEPOSIT && !settings.allowsDeposits() ->
          Optional.of(NO_DEPOSITS);
      case ObjectRoot _, BeaconBlockHeader _, AttestationData _ -> Optional.empty();
    };
  }
}
