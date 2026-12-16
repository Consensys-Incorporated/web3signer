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

import tech.pegasys.teku.infrastructure.bytes.Bytes4;
import tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader;
import tech.pegasys.teku.spec.datastructures.operations.AttestationData;

import org.apache.tuweni.bytes.Bytes32;

/**
 * What an eth2 signing root is computed from: the signed object and the fork fields of its domain.
 *
 * @param forkVersion the fork version the domain uses for the message, such as a deposit's own
 *     genesis fork version
 * @param genesisValidatorsRoot the genesis validators root the domain uses, which is zero for a
 *     deposit, a validator registration and a builder request auth
 */
public record Eth2SigningInputs(
    Bytes4 forkVersion, Bytes32 genesisValidatorsRoot, SignedObject object) {

  /** The object that is signed. */
  public sealed interface SignedObject permits BlockHeader, Attestation, DomainObjectRoot {}

  /** A block, signed under the beacon proposer domain. */
  public record BlockHeader(BeaconBlockHeader header) implements SignedObject {}

  /** An attestation, signed under the beacon attester domain. */
  public record Attestation(AttestationData data) implements SignedObject {}

  /** Any other object, as its hash tree root and the type of the domain it is signed under. */
  public record DomainObjectRoot(Bytes4 domainType, Bytes32 root) implements SignedObject {}
}
