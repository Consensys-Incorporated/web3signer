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

import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.BeaconBlockHeader;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.Checkpoint;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ValidatorRegistration;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.SignRequests;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignAttestation;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignBlock;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignValidatorRegistration;
import tech.pegasys.web3signer.enclave.protocol.SignType;

/**
 * Signing requests for tests, on the network of the given settings and with the signing root the
 * enclave computes.
 */
final class TestSignRequests {
  static final byte[] FORK_VERSION = {1, 2, 3, 4};

  private TestSignRequests() {}

  private static byte[] random(final int size) {
    return TestEnvelopes.randomBytes(size);
  }

  static SignBlock block(final byte[] pubKey, final KeySettings settings) {
    final BeaconBlockHeader header =
        new BeaconBlockHeader(7, 3, random(32), random(32), random(32));
    final SignBlock unsigned =
        new SignBlock(pubKey, FORK_VERSION, settings.genesisValidatorsRoot(), header, new byte[32]);
    return new SignBlock(
        pubKey, FORK_VERSION, settings.genesisValidatorsRoot(), header, root(unsigned, settings));
  }

  static SignAttestation attestation(final byte[] pubKey, final KeySettings settings) {
    final AttestationData data =
        new AttestationData(
            9, 1, random(32), new Checkpoint(1, random(32)), new Checkpoint(2, random(32)));
    final SignAttestation unsigned =
        new SignAttestation(
            pubKey, FORK_VERSION, settings.genesisValidatorsRoot(), data, new byte[32]);
    return new SignAttestation(
        pubKey, FORK_VERSION, settings.genesisValidatorsRoot(), data, root(unsigned, settings));
  }

  static SignValidatorRegistration registration(
      final byte[] pubKey, final byte[] feeRecipient, final KeySettings settings) {
    return registration(pubKey, pubKey, feeRecipient, settings);
  }

  /** A registration of {@code registeredKey} that {@code pubKey} signs. */
  static SignValidatorRegistration registration(
      final byte[] pubKey,
      final byte[] registeredKey,
      final byte[] feeRecipient,
      final KeySettings settings) {
    final ValidatorRegistration registration =
        new ValidatorRegistration(feeRecipient, 30_000_000, 1_700_000_000, registeredKey);
    final SignValidatorRegistration unsigned =
        new SignValidatorRegistration(pubKey, registration, new byte[32]);
    return new SignValidatorRegistration(pubKey, registration, root(unsigned, settings));
  }

  static SignProposerPreferences preferences(
      final byte[] pubKey, final byte[] feeRecipient, final KeySettings settings) {
    final ProposerPreferences preferences =
        new ProposerPreferences(random(32), 12, 5, feeRecipient, 36_000_000);
    final SignProposerPreferences unsigned =
        new SignProposerPreferences(
            pubKey, FORK_VERSION, settings.genesisValidatorsRoot(), preferences, new byte[32]);
    return new SignProposerPreferences(
        pubKey,
        FORK_VERSION,
        settings.genesisValidatorsRoot(),
        preferences,
        root(unsigned, settings));
  }

  static SignObjectRoot objectRoot(
      final byte[] pubKey, final SignType type, final KeySettings settings) {
    return objectRoot(pubKey, type, random(32), settings);
  }

  static SignObjectRoot objectRoot(
      final byte[] pubKey,
      final SignType type,
      final byte[] objectRoot,
      final KeySettings settings) {
    final SignObjectRoot unsigned =
        new SignObjectRoot(
            pubKey, type, FORK_VERSION, settings.genesisValidatorsRoot(), objectRoot, new byte[32]);
    return new SignObjectRoot(
        pubKey,
        type,
        FORK_VERSION,
        settings.genesisValidatorsRoot(),
        objectRoot,
        root(unsigned, settings));
  }

  /** A RANDAO reveal under the default settings, for tests that only need some request. */
  static SignObjectRoot any(final byte[] pubKey) {
    return objectRoot(pubKey, SignType.RANDAO_REVEAL, TestKeySettings.DEFAULT);
  }

  private static byte[] root(final SignRequest request, final KeySettings settings) {
    return SignRequests.computeSigningRoot(request, settings);
  }
}
