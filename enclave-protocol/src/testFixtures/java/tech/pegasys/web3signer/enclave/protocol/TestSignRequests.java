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

import tech.pegasys.web3signer.enclave.protocol.Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Containers.BeaconBlockHeader;
import tech.pegasys.web3signer.enclave.protocol.Containers.Checkpoint;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.ObjectRoot;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignPayload;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;

import java.security.SecureRandom;
import java.util.Random;

/**
 * Signing requests and random values for tests. The {@code (pubKey, ...)} builders carry the
 * signing root the enclave computes.
 */
public final class TestSignRequests {
  private static final byte[] FORK_VERSION = new byte[] {1, 2, 3, 4};
  private static final byte[] GENESIS_VALIDATORS_ROOT = new byte[32];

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

  // Random containers, for tests that need any valid one

  public static BeaconBlockHeader randomHeader(final Random random) {
    return new BeaconBlockHeader(
        random.nextLong(),
        random.nextLong(),
        randomBytes(random, 32),
        randomBytes(random, 32),
        randomBytes(random, 32));
  }

  public static AttestationData randomAttestationData(final Random random) {
    return new AttestationData(
        random.nextLong(),
        random.nextLong(),
        randomBytes(random, 32),
        new Checkpoint(random.nextLong(), randomBytes(random, 32)),
        new Checkpoint(random.nextLong(), randomBytes(random, 32)));
  }

  /** A request of {@code payload} with random key, fork fields and signing root. */
  public static SignRequest randomRequest(final Random random, final SignPayload payload) {
    return new SignRequest(
        randomBytes(random, 48),
        randomBytes(random, 4),
        randomBytes(random, 32),
        payload,
        randomBytes(random, 32));
  }

  // Requests with the right signing root

  public static SignRequest block(final byte[] pubKey) {
    return request(
        pubKey, new BeaconBlockHeader(7, 3, randomBytes(32), randomBytes(32), randomBytes(32)));
  }

  public static SignRequest attestation(final byte[] pubKey) {
    return request(
        pubKey,
        new AttestationData(
            9,
            1,
            randomBytes(32),
            new Checkpoint(1, randomBytes(32)),
            new Checkpoint(2, randomBytes(32))));
  }

  public static SignRequest objectRoot(final byte[] pubKey, final SignType type) {
    return objectRoot(pubKey, type, randomBytes(32));
  }

  public static SignRequest objectRoot(
      final byte[] pubKey, final SignType type, final byte[] objectRoot) {
    return request(pubKey, new ObjectRoot(type, objectRoot));
  }

  /** A RANDAO reveal, for tests that only need some request. */
  public static SignRequest any(final byte[] pubKey) {
    return objectRoot(pubKey, SignType.RANDAO_REVEAL);
  }

  public static SignRequest request(final byte[] pubKey, final SignPayload payload) {
    final SignRequest unsigned =
        new SignRequest(pubKey, FORK_VERSION, GENESIS_VALIDATORS_ROOT, payload, new byte[32]);
    return new SignRequest(
        unsigned.pubKey(),
        unsigned.forkVersion(),
        unsigned.genesisValidatorsRoot(),
        payload,
        SignRequests.computeSigningRoot(unsigned));
  }
}
