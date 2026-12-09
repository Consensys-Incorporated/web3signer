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

import static tech.pegasys.web3signer.enclave.protocol.Protocol.ROOT_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Ssz.checkSize;

import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignPayload;

import java.io.IOException;
import java.util.Objects;

/**
 * The consensus containers that the enclave signs as typed requests, with their hash tree roots.
 */
public final class Containers {
  private Containers() {}

  @SuppressWarnings("ArrayRecordComponent")
  public record BeaconBlockHeader(
      long slot, long proposerIndex, byte[] parentRoot, byte[] stateRoot, byte[] bodyRoot)
      implements SignPayload {

    public BeaconBlockHeader {
      checkSize(parentRoot, ROOT_SIZE, "parentRoot");
      checkSize(stateRoot, ROOT_SIZE, "stateRoot");
      checkSize(bodyRoot, ROOT_SIZE, "bodyRoot");
    }

    @Override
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
  }

  @SuppressWarnings("ArrayRecordComponent")
  public record Checkpoint(long epoch, byte[] root) {

    public Checkpoint {
      checkSize(root, ROOT_SIZE, "root");
    }

    byte[] hashTreeRoot() {
      return SszHash.merkleize(SszHash.uint64Chunk(epoch), root);
    }

    void encode(final Ssz.Writer out) {
      out.uint64(epoch).vector(root, ROOT_SIZE);
    }

    static Checkpoint decode(final Ssz.Reader in) throws IOException {
      return new Checkpoint(in.uint64(), in.vector(ROOT_SIZE));
    }
  }

  @SuppressWarnings("ArrayRecordComponent")
  public record AttestationData(
      long slot, long index, byte[] beaconBlockRoot, Checkpoint source, Checkpoint target)
      implements SignPayload {

    public AttestationData {
      checkSize(beaconBlockRoot, ROOT_SIZE, "beaconBlockRoot");
      Objects.requireNonNull(source, "source");
      Objects.requireNonNull(target, "target");
    }

    @Override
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
  }
}
