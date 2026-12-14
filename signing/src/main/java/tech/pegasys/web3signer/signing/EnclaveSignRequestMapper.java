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
package tech.pegasys.web3signer.signing;

import tech.pegasys.teku.spec.datastructures.state.Checkpoint;
import tech.pegasys.web3signer.enclave.protocol.Containers;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignPayload;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.SignType;
import tech.pegasys.web3signer.signing.Eth2SigningInputs.Attestation;
import tech.pegasys.web3signer.signing.Eth2SigningInputs.BlockHeader;
import tech.pegasys.web3signer.signing.Eth2SigningInputs.DomainObjectRoot;

/** Maps an eth2 message to the typed request an enclave key signs. */
public class EnclaveSignRequestMapper {

  /**
   * The request for {@code publicKey} to sign {@code message}. It carries the message's signing
   * root unchanged, which the enclave checks against the one it computes.
   *
   * @throws IllegalArgumentException when the enclave signs nothing under the message's domain
   */
  public SignRequest map(final byte[] publicKey, final Eth2SigningMessage message) {
    final Eth2SigningInputs inputs = message.inputs();
    return new SignRequest(
        publicKey,
        inputs.forkVersion().getWrappedBytes().toArray(),
        inputs.genesisValidatorsRoot().toArray(),
        payload(inputs.object()),
        message.signingRoot().toArray());
  }

  private SignPayload payload(final Eth2SigningInputs.SignedObject object) {
    return switch (object) {
      case BlockHeader(var header) ->
          new Containers.BeaconBlockHeader(
              header.getSlot().longValue(),
              header.getProposerIndex().longValue(),
              header.getParentRoot().toArray(),
              header.getStateRoot().toArray(),
              header.getBodyRoot().toArray());
      case Attestation(var data) ->
          new Containers.AttestationData(
              data.getSlot().longValue(),
              data.getIndex().longValue(),
              data.getBeaconBlockRoot().toArray(),
              checkpoint(data.getSource()),
              checkpoint(data.getTarget()));
      case DomainObjectRoot(var domainType, var root) ->
          new ObjectRoot(
              SignType.fromDomainType(domainType.getWrappedBytes().toArray()), root.toArray());
    };
  }

  private Containers.Checkpoint checkpoint(final Checkpoint checkpoint) {
    return new Containers.Checkpoint(
        checkpoint.getEpoch().longValue(), checkpoint.getRoot().toArray());
  }
}
