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

import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.BeaconBlockHeader;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.Checkpoint;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ValidatorRegistration;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignPayload;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;

import java.security.SecureRandom;
import java.util.Random;

/**
 * Signing requests and random values for tests. The {@code (pubKey, ..., settings)} builders sign
 * on the network of the given settings, with the signing root the enclave computes.
 */
public final class TestSignRequests {
  public static final ByteVector FORK_VERSION = ByteVector.of(new byte[] {1, 2, 3, 4});

  private static final Random RANDOM = new SecureRandom();

  private TestSignRequests() {}

  public static byte[] randomBytes(final int size) {
    return randomBytes(RANDOM, size);
  }

  public static byte[] randomBytes(final Random random, final int size) {
    final byte[] bytes = new byte[size];
    random.nextBytes(bytes);
    return bytes;
  }

  public static ByteVector randomVector(final int size) {
    return randomVector(RANDOM, size);
  }

  public static ByteVector randomVector(final Random random, final int size) {
    return ByteVector.of(randomBytes(random, size));
  }

  // Random containers, for tests that need any valid one

  public static BeaconBlockHeader randomHeader(final Random random) {
    return new BeaconBlockHeader(
        random.nextLong(),
        random.nextLong(),
        randomVector(random, 32),
        randomVector(random, 32),
        randomVector(random, 32));
  }

  public static AttestationData randomAttestationData(final Random random) {
    return new AttestationData(
        random.nextLong(),
        random.nextLong(),
        randomVector(random, 32),
        new Checkpoint(random.nextLong(), randomVector(random, 32)),
        new Checkpoint(random.nextLong(), randomVector(random, 32)));
  }

  public static ValidatorRegistration randomRegistration(
      final Random random, final ByteVector registeredKey) {
    return new ValidatorRegistration(
        randomVector(random, 20), random.nextLong(), random.nextLong(), registeredKey);
  }

  public static ProposerPreferences randomPreferences(final Random random) {
    return new ProposerPreferences(
        randomVector(random, 32),
        random.nextLong(),
        random.nextLong(),
        randomVector(random, 20),
        random.nextLong());
  }

  /** A request of {@code payload} with random key, fork fields and signing root. */
  public static SignRequest randomRequest(final Random random, final SignPayload payload) {
    return new SignRequest(
        randomVector(random, 48),
        randomVector(random, 4),
        randomVector(random, 32),
        payload,
        randomVector(random, 32));
  }

  // Requests with the right signing root

  public static SignRequest block(final byte[] pubKey, final KeySettings settings) {
    return request(
        pubKey,
        new BeaconBlockHeader(7, 3, randomVector(32), randomVector(32), randomVector(32)),
        settings);
  }

  public static SignRequest attestation(final byte[] pubKey, final KeySettings settings) {
    return request(
        pubKey,
        new AttestationData(
            9,
            1,
            randomVector(32),
            new Checkpoint(1, randomVector(32)),
            new Checkpoint(2, randomVector(32))),
        settings);
  }

  public static SignRequest registration(
      final byte[] pubKey, final byte[] feeRecipient, final KeySettings settings) {
    return registration(pubKey, pubKey, feeRecipient, settings);
  }

  /** A registration of {@code registeredKey} that {@code pubKey} signs. */
  public static SignRequest registration(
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

  public static SignRequest preferences(
      final byte[] pubKey, final byte[] feeRecipient, final KeySettings settings) {
    return request(
        pubKey,
        new ProposerPreferences(randomVector(32), 12, 5, ByteVector.of(feeRecipient), 36_000_000),
        settings);
  }

  public static SignRequest objectRoot(
      final byte[] pubKey, final SignType type, final KeySettings settings) {
    return objectRoot(pubKey, type, randomVector(32), settings);
  }

  public static SignRequest objectRoot(
      final byte[] pubKey,
      final SignType type,
      final ByteVector objectRoot,
      final KeySettings settings) {
    return request(pubKey, new ObjectRoot(type, objectRoot), settings);
  }

  /** A RANDAO reveal under the default settings, for tests that only need some request. */
  public static SignRequest any(final byte[] pubKey) {
    return objectRoot(pubKey, SignType.RANDAO_REVEAL, TestKeySettings.DEFAULT);
  }

  public static SignRequest request(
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
