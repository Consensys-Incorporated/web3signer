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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.ethereum.execution.types.Eth1Address;
import tech.pegasys.teku.infrastructure.bytes.Bytes20;
import tech.pegasys.teku.infrastructure.bytes.Bytes4;
import tech.pegasys.teku.infrastructure.unsigned.UInt64;
import tech.pegasys.teku.spec.Spec;
import tech.pegasys.teku.spec.SpecFactory;
import tech.pegasys.teku.spec.datastructures.blocks.BeaconBlockHeader;
import tech.pegasys.teku.spec.datastructures.builder.ValidatorRegistrationSchema;
import tech.pegasys.teku.spec.datastructures.epbs.versions.gloas.ProposerPreferencesSchema;
import tech.pegasys.teku.spec.datastructures.operations.AttestationData;
import tech.pegasys.teku.spec.datastructures.state.Checkpoint;
import tech.pegasys.teku.spec.logic.common.helpers.MiscHelpers;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ValidatorRegistration;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Random;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

/** The hash tree roots and the signing root computed here equal Teku's. */
class HashTreeRootTest {
  private static final Spec SPEC = SpecFactory.create("mainnet");
  private static final MiscHelpers MISC_HELPERS = SPEC.atSlot(UInt64.ZERO).miscHelpers();
  private static final long[] SLOTS = {-1L, 0L, 1L, Long.MIN_VALUE, Long.MAX_VALUE};

  private final Random random = new Random(7);

  private byte[] bytes(final int size) {
    final byte[] value = new byte[size];
    random.nextBytes(value);
    return value;
  }

  private static ByteVector vec(final byte[] bytes) {
    return ByteVector.of(bytes);
  }

  private long number() {
    return random.nextLong();
  }

  @Test
  void rootOfHeaderWithMaxSlotMatchesTeku() {
    assertHeaderMatchesTeku(-1L, number());
  }

  @Test
  void headerRootMatchesTeku() {
    for (final long slot : SLOTS) {
      assertHeaderMatchesTeku(slot, number());
    }
    for (int i = 0; i < 20; i++) {
      assertHeaderMatchesTeku(number(), number());
    }
  }

  private void assertHeaderMatchesTeku(final long slot, final long proposer) {
    final byte[] parent = bytes(32);
    final byte[] state = bytes(32);
    final byte[] body = bytes(32);
    final BeaconBlockHeader teku =
        new BeaconBlockHeader(
            UInt64.fromLongBits(slot),
            UInt64.fromLongBits(proposer),
            Bytes32.wrap(parent),
            Bytes32.wrap(state),
            Bytes32.wrap(body));
    assertThat(
            new Eth2Containers.BeaconBlockHeader(slot, proposer, vec(parent), vec(state), vec(body))
                .hashTreeRoot()
                .toArray())
        .isEqualTo(teku.hashTreeRoot().toArrayUnsafe());
  }

  @Test
  void attestationDataRootMatchesTeku() {
    for (int i = 0; i < 25; i++) {
      final long slot = i < SLOTS.length ? SLOTS[i] : number();
      final long index = number();
      final long sourceEpoch = number();
      final long targetEpoch = i == 0 ? -1L : number();
      final byte[] head = bytes(32);
      final byte[] sourceRoot = bytes(32);
      final byte[] targetRoot = bytes(32);
      final AttestationData teku =
          new AttestationData(
              UInt64.fromLongBits(slot),
              UInt64.fromLongBits(index),
              Bytes32.wrap(head),
              new Checkpoint(UInt64.fromLongBits(sourceEpoch), Bytes32.wrap(sourceRoot)),
              new Checkpoint(UInt64.fromLongBits(targetEpoch), Bytes32.wrap(targetRoot)));
      final Eth2Containers.AttestationData ours =
          new Eth2Containers.AttestationData(
              slot,
              index,
              vec(head),
              new Eth2Containers.Checkpoint(sourceEpoch, vec(sourceRoot)),
              new Eth2Containers.Checkpoint(targetEpoch, vec(targetRoot)));
      assertThat(ours.hashTreeRoot().toArray()).isEqualTo(teku.hashTreeRoot().toArrayUnsafe());
    }
  }

  @Test
  void validatorRegistrationRootMatchesTeku() {
    for (int i = 0; i < 25; i++) {
      final byte[] feeRecipient = bytes(20);
      final long gasLimit = i == 0 ? -1L : number();
      final long timestamp = number();
      final BLSKeyPair keyPair = BLSKeyPair.random(new SecureRandom());
      final byte[] pubKey = keyPair.getPublicKey().toSSZBytes().toArrayUnsafe();
      final var teku =
          new ValidatorRegistrationSchema()
              .create(
                  new Bytes20(Bytes.wrap(feeRecipient)),
                  UInt64.fromLongBits(gasLimit),
                  UInt64.fromLongBits(timestamp),
                  keyPair.getPublicKey());
      assertThat(
              new ValidatorRegistration(vec(feeRecipient), gasLimit, timestamp, vec(pubKey))
                  .hashTreeRoot()
                  .toArray())
          .isEqualTo(teku.hashTreeRoot().toArrayUnsafe());
    }
  }

  @Test
  void proposerPreferencesRootMatchesTeku() {
    for (int i = 0; i < 25; i++) {
      final byte[] dependentRoot = bytes(32);
      final long slot = i < SLOTS.length ? SLOTS[i] : number();
      final long validatorIndex = number();
      final byte[] feeRecipient = bytes(20);
      final long gasLimit = i == 0 ? -1L : number();
      final var teku =
          new ProposerPreferencesSchema()
              .create(
                  Bytes32.wrap(dependentRoot),
                  UInt64.fromLongBits(slot),
                  UInt64.fromLongBits(validatorIndex),
                  Eth1Address.fromBytes(Bytes.wrap(feeRecipient)),
                  UInt64.fromLongBits(gasLimit));
      assertThat(
              new ProposerPreferences(
                      vec(dependentRoot), slot, validatorIndex, vec(feeRecipient), gasLimit)
                  .hashTreeRoot()
                  .toArray())
          .isEqualTo(teku.hashTreeRoot().toArrayUnsafe());
    }
  }

  @Test
  void domainAndSigningRootMatchTeku() {
    for (int i = 0; i < 25; i++) {
      final byte[] domainType = bytes(4);
      final byte[] forkVersion = bytes(4);
      final byte[] gvr = bytes(32);
      final byte[] objectRoot = bytes(32);
      final Bytes32 teku =
          MISC_HELPERS.computeDomain(
              new Bytes4(Bytes.wrap(domainType)),
              new Bytes4(Bytes.wrap(forkVersion)),
              Bytes32.wrap(gvr));
      final ByteVector domain = Eth2Containers.domain(vec(domainType), vec(forkVersion), vec(gvr));
      assertThat(domain.toArray()).isEqualTo(teku.toArrayUnsafe());
      assertThat(Eth2Containers.signingRoot(vec(objectRoot), domain).toArray())
          .isEqualTo(
              MISC_HELPERS.computeSigningRoot(Bytes32.wrap(objectRoot), teku).toArrayUnsafe());
    }
  }

  @Test
  void recordsRoundTripThroughSsz() throws IOException {
    final var registration =
        new ValidatorRegistration(vec(bytes(20)), number(), number(), vec(bytes(48)));
    final var preferences =
        new ProposerPreferences(vec(bytes(32)), number(), number(), vec(bytes(20)), number());
    final var attestation =
        new Eth2Containers.AttestationData(
            number(),
            number(),
            vec(bytes(32)),
            new Eth2Containers.Checkpoint(number(), vec(bytes(32))),
            new Eth2Containers.Checkpoint(number(), vec(bytes(32))));
    final var header =
        new Eth2Containers.BeaconBlockHeader(
            number(), number(), vec(bytes(32)), vec(bytes(32)), vec(bytes(32)));

    assertThat(
            Ssz.readContainer(
                encoded(registration::encode, 84),
                "test",
                Eth2Containers.ValidatorRegistration::decode))
        .isEqualTo(registration);
    assertThat(
            Ssz.readContainer(
                encoded(preferences::encode, 76),
                "test",
                Eth2Containers.ProposerPreferences::decode))
        .isEqualTo(preferences);
    assertThat(
            Ssz.readContainer(
                encoded(attestation::encode, 128), "test", Eth2Containers.AttestationData::decode))
        .isEqualTo(attestation);
    assertThat(
            Ssz.readContainer(
                encoded(header::encode, 112), "test", Eth2Containers.BeaconBlockHeader::decode))
        .isEqualTo(header);
  }

  private static byte[] encoded(
      final java.util.function.Consumer<Ssz.Writer> encode, final int size) {
    final Ssz.Writer writer = Ssz.writeContainer();
    encode.accept(writer);
    final byte[] bytes = writer.toBytes();
    assertThat(bytes).hasSize(size);
    return bytes;
  }

  @Test
  void recordsCheckSizes() {
    assertThatThrownBy(() -> new Eth2Containers.Checkpoint(1, ByteVector.zeros(31)))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("root is 31 bytes, expected 32");
    assertThatThrownBy(
            () -> new ValidatorRegistration(ByteVector.zeros(20), 1, 1, ByteVector.zeros(47)))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(
            () ->
                Eth2Containers.domain(
                    ByteVector.zeros(3), ByteVector.zeros(4), ByteVector.zeros(32)))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
