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
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.Checkpoint;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ValidatorRegistration;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.SignRequests;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignPayload;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.SignType;

/**
 * Signing requests for tests, on the network of the given settings and with the signing root the
 * enclave computes.
 */
final class TestSignRequests {
  static final ByteVector FORK_VERSION = ByteVector.of(new byte[] {1, 2, 3, 4});

  private TestSignRequests() {}

  private static ByteVector random(final int size) {
    return ByteVector.of(TestEnvelopes.randomBytes(size));
  }

  static SignRequest block(final byte[] pubKey, final KeySettings settings) {
    return request(
        pubKey, new BeaconBlockHeader(7, 3, random(32), random(32), random(32)), settings);
  }

  static SignRequest attestation(final byte[] pubKey, final KeySettings settings) {
    return request(
        pubKey,
        new AttestationData(
            9, 1, random(32), new Checkpoint(1, random(32)), new Checkpoint(2, random(32))),
        settings);
  }

  static SignRequest registration(
      final byte[] pubKey, final byte[] feeRecipient, final KeySettings settings) {
    return registration(pubKey, pubKey, feeRecipient, settings);
  }

  /** A registration of {@code registeredKey} that {@code pubKey} signs. */
  static SignRequest registration(
      final byte[] pubKey,
      final byte[] registeredKey,
      final byte[] feeRecipient,
      final KeySettings settings) {
    return request(
        pubKey,
        new ValidatorRegistration(
            ByteVector.of(feeRecipient), 30_000_000, 1_700_000_000, ByteVector.of(registeredKey)),
        settings);
  }

  static SignRequest preferences(
      final byte[] pubKey, final byte[] feeRecipient, final KeySettings settings) {
    return request(
        pubKey,
        new ProposerPreferences(random(32), 12, 5, ByteVector.of(feeRecipient), 36_000_000),
        settings);
  }

  static SignRequest objectRoot(
      final byte[] pubKey, final SignType type, final KeySettings settings) {
    return objectRoot(pubKey, type, random(32), settings);
  }

  static SignRequest objectRoot(
      final byte[] pubKey,
      final SignType type,
      final ByteVector objectRoot,
      final KeySettings settings) {
    return request(pubKey, new ObjectRoot(type, objectRoot), settings);
  }

  /** A RANDAO reveal under the default settings, for tests that only need some request. */
  static SignRequest any(final byte[] pubKey) {
    return objectRoot(pubKey, SignType.RANDAO_REVEAL, TestKeySettings.DEFAULT);
  }

  private static SignRequest request(
      final byte[] pubKey, final SignPayload payload, final KeySettings settings) {
    final SignRequest unsigned =
        new SignRequest(
            ByteVector.of(pubKey),
            FORK_VERSION,
            settings.genesisValidatorsRoot(),
            payload,
            ByteVector.zeros(32));
    return new SignRequest(
        unsigned.pubKey(),
        unsigned.forkVersion(),
        unsigned.genesisValidatorsRoot(),
        payload,
        SignRequests.computeSigningRoot(unsigned, settings));
  }
}
