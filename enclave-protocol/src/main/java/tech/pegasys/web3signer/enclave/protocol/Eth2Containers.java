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

import java.io.IOException;
import java.util.Arrays;
import java.util.Objects;

/**
 * The eth2 containers that the enclave signs as typed requests, with their hash tree roots, and the
 * signing root computation. Byte arrays are copied in and out, and compared by content.
 */
public final class Eth2Containers {
  private static final int ROOT_SIZE = 32;
  private static final int ADDRESS_SIZE = 20;
  private static final int PUBLIC_KEY_SIZE = 48;
  private static final int VERSION_SIZE = 4;

  private Eth2Containers() {}

  /** {@code compute_domain}: the domain type, then the first 28 bytes of the fork data root. */
  public static byte[] domain(
      final byte[] domainType, final byte[] forkVersion, final byte[] genesisValidatorsRoot) {
    checkSize(domainType, VERSION_SIZE, "domainType");
    checkSize(forkVersion, VERSION_SIZE, "forkVersion");
    checkSize(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot");
    final byte[] forkDataRoot =
        SszHash.merkleize(SszHash.bytesChunk(forkVersion), genesisValidatorsRoot);
    final byte[] domain = new byte[ROOT_SIZE];
    System.arraycopy(domainType, 0, domain, 0, VERSION_SIZE);
    System.arraycopy(forkDataRoot, 0, domain, VERSION_SIZE, ROOT_SIZE - VERSION_SIZE);
    return domain;
  }

  /** {@code compute_signing_root}: the root of {@code SigningData(object_root, domain)}. */
  public static byte[] signingRoot(final byte[] objectRoot, final byte[] domain) {
    checkSize(objectRoot, ROOT_SIZE, "objectRoot");
    checkSize(domain, ROOT_SIZE, "domain");
    return SszHash.merkleize(objectRoot, domain);
  }

  private static void checkSize(final byte[] value, final int size, final String name) {
    Objects.requireNonNull(value, name);
    if (value.length != size) {
      throw new IllegalArgumentException(name + " is " + value.length + " bytes, expected " + size);
    }
  }

  private static byte[] copyOf(final byte[] value, final int size, final String name) {
    checkSize(value, size, name);
    return value.clone();
  }

  @SuppressWarnings("ArrayRecordComponent")
  public record BeaconBlockHeader(
      long slot, long proposerIndex, byte[] parentRoot, byte[] stateRoot, byte[] bodyRoot) {

    public BeaconBlockHeader {
      parentRoot = copyOf(parentRoot, ROOT_SIZE, "parentRoot");
      stateRoot = copyOf(stateRoot, ROOT_SIZE, "stateRoot");
      bodyRoot = copyOf(bodyRoot, ROOT_SIZE, "bodyRoot");
    }

    @Override
    public byte[] parentRoot() {
      return parentRoot.clone();
    }

    @Override
    public byte[] stateRoot() {
      return stateRoot.clone();
    }

    @Override
    public byte[] bodyRoot() {
      return bodyRoot.clone();
    }

    public byte[] hashTreeRoot() {
      return SszHash.merkleize(
          SszHash.uint64Chunk(slot),
          SszHash.uint64Chunk(proposerIndex),
          parentRoot,
          stateRoot,
          bodyRoot);
    }

    void encode(final Ssz.Writer out) {
      out.uint64(slot)
          .uint64(proposerIndex)
          .vector(parentRoot, ROOT_SIZE)
          .vector(stateRoot, ROOT_SIZE)
          .vector(bodyRoot, ROOT_SIZE);
    }

    static BeaconBlockHeader decode(final Ssz.Reader in) throws IOException {
      return new BeaconBlockHeader(
          in.uint64(),
          in.uint64(),
          in.vector(ROOT_SIZE),
          in.vector(ROOT_SIZE),
          in.vector(ROOT_SIZE));
    }

    // by content: the record default compares the arrays by identity
    @Override
    public boolean equals(final Object other) {
      return other instanceof BeaconBlockHeader that
          && slot == that.slot
          && proposerIndex == that.proposerIndex
          && Arrays.equals(parentRoot, that.parentRoot)
          && Arrays.equals(stateRoot, that.stateRoot)
          && Arrays.equals(bodyRoot, that.bodyRoot);
    }

    @Override
    public int hashCode() {
      return Objects.hash(
          slot,
          proposerIndex,
          Arrays.hashCode(parentRoot),
          Arrays.hashCode(stateRoot),
          Arrays.hashCode(bodyRoot));
    }
  }

  @SuppressWarnings("ArrayRecordComponent")
  public record Checkpoint(long epoch, byte[] root) {

    public Checkpoint {
      root = copyOf(root, ROOT_SIZE, "root");
    }

    @Override
    public byte[] root() {
      return root.clone();
    }

    public byte[] hashTreeRoot() {
      return SszHash.merkleize(SszHash.uint64Chunk(epoch), root);
    }

    void encode(final Ssz.Writer out) {
      out.uint64(epoch).vector(root, ROOT_SIZE);
    }

    static Checkpoint decode(final Ssz.Reader in) throws IOException {
      return new Checkpoint(in.uint64(), in.vector(ROOT_SIZE));
    }

    @Override
    public boolean equals(final Object other) {
      return other instanceof Checkpoint that
          && epoch == that.epoch
          && Arrays.equals(root, that.root);
    }

    @Override
    public int hashCode() {
      return Objects.hash(epoch, Arrays.hashCode(root));
    }
  }

  @SuppressWarnings("ArrayRecordComponent")
  public record AttestationData(
      long slot, long index, byte[] beaconBlockRoot, Checkpoint source, Checkpoint target) {

    public AttestationData {
      beaconBlockRoot = copyOf(beaconBlockRoot, ROOT_SIZE, "beaconBlockRoot");
      Objects.requireNonNull(source, "source");
      Objects.requireNonNull(target, "target");
    }

    @Override
    public byte[] beaconBlockRoot() {
      return beaconBlockRoot.clone();
    }

    public byte[] hashTreeRoot() {
      return SszHash.merkleize(
          SszHash.uint64Chunk(slot),
          SszHash.uint64Chunk(index),
          beaconBlockRoot,
          source.hashTreeRoot(),
          target.hashTreeRoot());
    }

    void encode(final Ssz.Writer out) {
      out.uint64(slot).uint64(index).vector(beaconBlockRoot, ROOT_SIZE);
      source.encode(out);
      target.encode(out);
    }

    static AttestationData decode(final Ssz.Reader in) throws IOException {
      return new AttestationData(
          in.uint64(),
          in.uint64(),
          in.vector(ROOT_SIZE),
          Checkpoint.decode(in),
          Checkpoint.decode(in));
    }

    @Override
    public boolean equals(final Object other) {
      return other instanceof AttestationData that
          && slot == that.slot
          && index == that.index
          && Arrays.equals(beaconBlockRoot, that.beaconBlockRoot)
          && source.equals(that.source)
          && target.equals(that.target);
    }

    @Override
    public int hashCode() {
      return Objects.hash(slot, index, Arrays.hashCode(beaconBlockRoot), source, target);
    }
  }

  @SuppressWarnings("ArrayRecordComponent")
  public record ValidatorRegistration(
      byte[] feeRecipient, long gasLimit, long timestamp, byte[] pubKey) {

    public ValidatorRegistration {
      feeRecipient = copyOf(feeRecipient, ADDRESS_SIZE, "feeRecipient");
      pubKey = copyOf(pubKey, PUBLIC_KEY_SIZE, "pubKey");
    }

    @Override
    public byte[] feeRecipient() {
      return feeRecipient.clone();
    }

    @Override
    public byte[] pubKey() {
      return pubKey.clone();
    }

    public byte[] hashTreeRoot() {
      return SszHash.merkleize(
          SszHash.bytesChunk(feeRecipient),
          SszHash.uint64Chunk(gasLimit),
          SszHash.uint64Chunk(timestamp),
          SszHash.bytes48Root(pubKey));
    }

    void encode(final Ssz.Writer out) {
      out.vector(feeRecipient, ADDRESS_SIZE)
          .uint64(gasLimit)
          .uint64(timestamp)
          .vector(pubKey, PUBLIC_KEY_SIZE);
    }

    static ValidatorRegistration decode(final Ssz.Reader in) throws IOException {
      return new ValidatorRegistration(
          in.vector(ADDRESS_SIZE), in.uint64(), in.uint64(), in.vector(PUBLIC_KEY_SIZE));
    }

    @Override
    public boolean equals(final Object other) {
      return other instanceof ValidatorRegistration that
          && gasLimit == that.gasLimit
          && timestamp == that.timestamp
          && Arrays.equals(feeRecipient, that.feeRecipient)
          && Arrays.equals(pubKey, that.pubKey);
    }

    @Override
    public int hashCode() {
      return Objects.hash(
          Arrays.hashCode(feeRecipient), gasLimit, timestamp, Arrays.hashCode(pubKey));
    }
  }

  @SuppressWarnings("ArrayRecordComponent")
  public record ProposerPreferences(
      byte[] dependentRoot,
      long proposalSlot,
      long validatorIndex,
      byte[] feeRecipient,
      long targetGasLimit) {

    public ProposerPreferences {
      dependentRoot = copyOf(dependentRoot, ROOT_SIZE, "dependentRoot");
      feeRecipient = copyOf(feeRecipient, ADDRESS_SIZE, "feeRecipient");
    }

    @Override
    public byte[] dependentRoot() {
      return dependentRoot.clone();
    }

    @Override
    public byte[] feeRecipient() {
      return feeRecipient.clone();
    }

    public byte[] hashTreeRoot() {
      return SszHash.merkleize(
          dependentRoot,
          SszHash.uint64Chunk(proposalSlot),
          SszHash.uint64Chunk(validatorIndex),
          SszHash.bytesChunk(feeRecipient),
          SszHash.uint64Chunk(targetGasLimit));
    }

    void encode(final Ssz.Writer out) {
      out.vector(dependentRoot, ROOT_SIZE)
          .uint64(proposalSlot)
          .uint64(validatorIndex)
          .vector(feeRecipient, ADDRESS_SIZE)
          .uint64(targetGasLimit);
    }

    static ProposerPreferences decode(final Ssz.Reader in) throws IOException {
      return new ProposerPreferences(
          in.vector(ROOT_SIZE), in.uint64(), in.uint64(), in.vector(ADDRESS_SIZE), in.uint64());
    }

    @Override
    public boolean equals(final Object other) {
      return other instanceof ProposerPreferences that
          && proposalSlot == that.proposalSlot
          && validatorIndex == that.validatorIndex
          && targetGasLimit == that.targetGasLimit
          && Arrays.equals(dependentRoot, that.dependentRoot)
          && Arrays.equals(feeRecipient, that.feeRecipient);
    }

    @Override
    public int hashCode() {
      return Objects.hash(
          Arrays.hashCode(dependentRoot),
          proposalSlot,
          validatorIndex,
          Arrays.hashCode(feeRecipient),
          targetGasLimit);
    }
  }
}
