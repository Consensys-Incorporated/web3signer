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

import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignAttestation;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignBlock;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignValidatorRegistration;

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
  private static final String ANOTHER_KEY = "the registration is for another key";
  private static final String OTHER_FEE_RECIPIENT = "the fee recipient differs from the key's";

  /** The fixed reason the key may not sign {@code request}, or empty when it may. */
  Optional<String> refusal(final SignRequest request, final KeySettings settings) {
    final Optional<String> network = network(request, settings);
    return network.isPresent() ? network : allowed(request, settings);
  }

  private Optional<String> network(final SignRequest request, final KeySettings settings) {
    final byte[] root =
        switch (request) {
          case SignBlock r -> r.genesisValidatorsRoot();
          case SignAttestation r -> r.genesisValidatorsRoot();
          case SignProposerPreferences r -> r.genesisValidatorsRoot();
          // genesis domain types sign under a zero root, whatever the request carries
          case SignObjectRoot r -> r.type().genesisDomain() ? null : r.genesisValidatorsRoot();
          case SignValidatorRegistration r -> null;
        };
    return root == null || Arrays.equals(root, settings.genesisValidatorsRoot())
        ? Optional.empty()
        : Optional.of(OTHER_NETWORK);
  }

  private Optional<String> allowed(final SignRequest request, final KeySettings settings) {
    return switch (request) {
      case SignObjectRoot r -> flag(r.type().requiredFlag(), settings);
      case SignValidatorRegistration r ->
          !Arrays.equals(r.registration().pubKey(), r.pubKey())
              ? Optional.of(ANOTHER_KEY)
              : feeRecipient(r.registration().feeRecipient(), settings);
      case SignProposerPreferences r -> feeRecipient(r.preferences().feeRecipient(), settings);
      case SignBlock r -> Optional.empty();
      case SignAttestation r -> Optional.empty();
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

  private Optional<String> feeRecipient(final byte[] requested, final KeySettings settings) {
    return settings
        .feeRecipient()
        .filter(feeRecipient -> !Arrays.equals(feeRecipient, requested))
        .map(differs -> OTHER_FEE_RECIPIENT);
  }
}
