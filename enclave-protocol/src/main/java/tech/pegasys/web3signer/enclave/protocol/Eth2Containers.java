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

import static tech.pegasys.web3signer.enclave.protocol.ByteVector.check;

import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignPayload;

import java.io.IOException;
import java.util.Objects;

/**
 * The eth2 containers that the enclave signs as typed requests, with their hash tree roots, and the
 * signing root computation.
 */
public final class Eth2Containers {
  private static final int ROOT_SIZE = 32;
  private static final int ADDRESS_SIZE = 20;
  private static final int PUBLIC_KEY_SIZE = 48;
  private static final int VERSION_SIZE = 4;

  private Eth2Containers() {}

  /** {@code compute_domain}: the domain type, then the first 28 bytes of the fork data root. */
  public static ByteVector domain(
      final ByteVector domainType,
      final ByteVector forkVersion,
      final ByteVector genesisValidatorsRoot) {
    check(domainType, VERSION_SIZE, "domainType");
    check(forkVersion, VERSION_SIZE, "forkVersion");
    check(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot");
    final byte[] forkDataRoot =
        SszHash.merkleize(
            SszHash.bytesChunk(forkVersion.toArray()), genesisValidatorsRoot.toArray());
    final byte[] domain = new byte[ROOT_SIZE];
    System.arraycopy(domainType.toArray(), 0, domain, 0, VERSION_SIZE);
    System.arraycopy(forkDataRoot, 0, domain, VERSION_SIZE, ROOT_SIZE - VERSION_SIZE);
    return ByteVector.of(domain);
  }

  /** {@code compute_signing_root}: the root of {@code SigningData(object_root, domain)}. */
  public static ByteVector signingRoot(final ByteVector objectRoot, final ByteVector domain) {
    check(objectRoot, ROOT_SIZE, "objectRoot");
    check(domain, ROOT_SIZE, "domain");
    return ByteVector.of(SszHash.merkleize(objectRoot.toArray(), domain.toArray()));
  }

  public record BeaconBlockHeader(
      long slot,
      long proposerIndex,
      ByteVector parentRoot,
      ByteVector stateRoot,
      ByteVector bodyRoot)
      implements SignPayload {

    public BeaconBlockHeader {
      check(parentRoot, ROOT_SIZE, "parentRoot");
      check(stateRoot, ROOT_SIZE, "stateRoot");
      check(bodyRoot, ROOT_SIZE, "bodyRoot");
    }

    @Override
    public ByteVector hashTreeRoot() {
      return ByteVector.of(
          SszHash.merkleize(
              SszHash.uint64Chunk(slot),
              SszHash.uint64Chunk(proposerIndex),
              parentRoot.toArray(),
              stateRoot.toArray(),
              bodyRoot.toArray()));
    }

    @Override
    public int opcode() {
      return Protocol.SIGN_BLOCK;
    }

    @Override
    public ByteVector domainType() {
      return SignRequests.BEACON_PROPOSER;
    }

    void encode(final Ssz.Writer out) {
      out.uint64(slot).uint64(proposerIndex).vector(parentRoot).vector(stateRoot).vector(bodyRoot);
    }

    static BeaconBlockHeader decode(final Ssz.Reader in) throws IOException {
      return new BeaconBlockHeader(
          in.uint64(),
          in.uint64(),
          in.byteVector(ROOT_SIZE),
          in.byteVector(ROOT_SIZE),
          in.byteVector(ROOT_SIZE));
    }
  }

  public record Checkpoint(long epoch, ByteVector root) {

    public Checkpoint {
      check(root, ROOT_SIZE, "root");
    }

    public ByteVector hashTreeRoot() {
      return ByteVector.of(SszHash.merkleize(SszHash.uint64Chunk(epoch), root.toArray()));
    }

    void encode(final Ssz.Writer out) {
      out.uint64(epoch).vector(root);
    }

    static Checkpoint decode(final Ssz.Reader in) throws IOException {
      return new Checkpoint(in.uint64(), in.byteVector(ROOT_SIZE));
    }
  }

  public record AttestationData(
      long slot, long index, ByteVector beaconBlockRoot, Checkpoint source, Checkpoint target)
      implements SignPayload {

    public AttestationData {
      check(beaconBlockRoot, ROOT_SIZE, "beaconBlockRoot");
      Objects.requireNonNull(source, "source");
      Objects.requireNonNull(target, "target");
    }

    @Override
    public ByteVector hashTreeRoot() {
      return ByteVector.of(
          SszHash.merkleize(
              SszHash.uint64Chunk(slot),
              SszHash.uint64Chunk(index),
              beaconBlockRoot.toArray(),
              source.hashTreeRoot().toArray(),
              target.hashTreeRoot().toArray()));
    }

    @Override
    public int opcode() {
      return Protocol.SIGN_ATTESTATION;
    }

    @Override
    public ByteVector domainType() {
      return SignRequests.BEACON_ATTESTER;
    }

    void encode(final Ssz.Writer out) {
      out.uint64(slot).uint64(index).vector(beaconBlockRoot);
      source.encode(out);
      target.encode(out);
    }

    static AttestationData decode(final Ssz.Reader in) throws IOException {
      return new AttestationData(
          in.uint64(),
          in.uint64(),
          in.byteVector(ROOT_SIZE),
          Checkpoint.decode(in),
          Checkpoint.decode(in));
    }
  }

  public record ValidatorRegistration(
      ByteVector feeRecipient, long gasLimit, long timestamp, ByteVector pubKey)
      implements SignPayload {

    public ValidatorRegistration {
      check(feeRecipient, ADDRESS_SIZE, "feeRecipient");
      check(pubKey, PUBLIC_KEY_SIZE, "pubKey");
    }

    @Override
    public ByteVector hashTreeRoot() {
      return ByteVector.of(
          SszHash.merkleize(
              SszHash.bytesChunk(feeRecipient.toArray()),
              SszHash.uint64Chunk(gasLimit),
              SszHash.uint64Chunk(timestamp),
              SszHash.bytes48Root(pubKey.toArray())));
    }

    @Override
    public int opcode() {
      return Protocol.SIGN_VALIDATOR_REGISTRATION;
    }

    @Override
    public ByteVector domainType() {
      return SignRequests.APPLICATION_BUILDER;
    }

    @Override
    public boolean genesisDomain() {
      return true;
    }

    void encode(final Ssz.Writer out) {
      out.vector(feeRecipient).uint64(gasLimit).uint64(timestamp).vector(pubKey);
    }

    static ValidatorRegistration decode(final Ssz.Reader in) throws IOException {
      return new ValidatorRegistration(
          in.byteVector(ADDRESS_SIZE), in.uint64(), in.uint64(), in.byteVector(PUBLIC_KEY_SIZE));
    }
  }

  public record ProposerPreferences(
      ByteVector dependentRoot,
      long proposalSlot,
      long validatorIndex,
      ByteVector feeRecipient,
      long targetGasLimit)
      implements SignPayload {

    public ProposerPreferences {
      check(dependentRoot, ROOT_SIZE, "dependentRoot");
      check(feeRecipient, ADDRESS_SIZE, "feeRecipient");
    }

    @Override
    public ByteVector hashTreeRoot() {
      return ByteVector.of(
          SszHash.merkleize(
              dependentRoot.toArray(),
              SszHash.uint64Chunk(proposalSlot),
              SszHash.uint64Chunk(validatorIndex),
              SszHash.bytesChunk(feeRecipient.toArray()),
              SszHash.uint64Chunk(targetGasLimit)));
    }

    @Override
    public int opcode() {
      return Protocol.SIGN_PROPOSER_PREFERENCES;
    }

    @Override
    public ByteVector domainType() {
      return SignRequests.PROPOSER_PREFERENCES_DOMAIN;
    }

    void encode(final Ssz.Writer out) {
      out.vector(dependentRoot)
          .uint64(proposalSlot)
          .uint64(validatorIndex)
          .vector(feeRecipient)
          .uint64(targetGasLimit);
    }

    static ProposerPreferences decode(final Ssz.Reader in) throws IOException {
      return new ProposerPreferences(
          in.byteVector(ROOT_SIZE),
          in.uint64(),
          in.uint64(),
          in.byteVector(ADDRESS_SIZE),
          in.uint64());
    }
  }
}
