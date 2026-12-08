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

import static tech.pegasys.web3signer.enclave.protocol.Protocol.FORK_VERSION_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.PUBLIC_KEY_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.ROOT_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.SIGNING_ROOT_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Ssz.checkSize;

import tech.pegasys.web3signer.enclave.protocol.Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Containers.BeaconBlockHeader;

import java.io.IOException;
import java.util.Objects;

/**
 * The signing requests: {@code SIGN_OBJECT_ROOT} for an object root, and one opcode for each typed
 * payload, whose root the enclave computes from the payload. Each carries the signing root the
 * caller expects, which the enclave checks against its own.
 */
public final class SignRequests {
  private static final int DOMAIN_TYPE_SIZE = 4;
  private static final byte[] ZERO_ROOT = new byte[ROOT_SIZE];
  private static final byte[] BEACON_PROPOSER = {0, 0, 0, 0};
  private static final byte[] BEACON_ATTESTER = {1, 0, 0, 0};

  private SignRequests() {}

  /**
   * A request to sign: the key, the fork fields of the network and what is signed. The fork fields
   * are ignored for a {@linkplain #genesisDomain() genesis domain} payload, which the enclave signs
   * under the key's settings instead.
   *
   * @param signingRoot the root the caller computed, which the enclave compares with its own.
   *     Compute it independently, not with {@link #computeSigningRoot}, or the check can never
   *     fail.
   */
  @SuppressWarnings("ArrayRecordComponent")
  public record SignRequest(
      byte[] pubKey,
      byte[] forkVersion,
      byte[] genesisValidatorsRoot,
      SignPayload payload,
      byte[] signingRoot) {

    public SignRequest {
      checkSize(pubKey, PUBLIC_KEY_SIZE, "pubKey");
      checkSize(forkVersion, FORK_VERSION_SIZE, "forkVersion");
      checkSize(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot");
      Objects.requireNonNull(payload, "payload");
      checkSize(signingRoot, SIGNING_ROOT_SIZE, "signingRoot");
    }

    /**
     * Whether the domain uses the key's genesis fork version and a zero root, not the request's.
     */
    public boolean genesisDomain() {
      return payload instanceof ObjectRoot o && o.type().genesisDomain();
    }

    /** The opcode of the request frame. */
    public int opcode() {
      return switch (payload) {
        case ObjectRoot _ -> Protocol.SIGN_OBJECT_ROOT;
        case BeaconBlockHeader _ -> Protocol.SIGN_BLOCK;
        case AttestationData _ -> Protocol.SIGN_ATTESTATION;
      };
    }
  }

  /** What a request signs. */
  public sealed interface SignPayload permits BeaconBlockHeader, AttestationData, ObjectRoot {

    /** The root of the object that is signed. */
    byte[] hashTreeRoot();
  }

  /**
   * The {@code SIGN_OBJECT_ROOT} payload: the caller computed the object root, the enclave the
   * domain.
   */
  @SuppressWarnings("ArrayRecordComponent")
  public record ObjectRoot(SignType type, byte[] root) implements SignPayload {

    public ObjectRoot {
      Objects.requireNonNull(type, "type");
      checkSize(root, ROOT_SIZE, "root");
    }

    @Override
    public byte[] hashTreeRoot() {
      return root;
    }

    void encode(final Ssz.Writer out) {
      out.uint8(type.code()).vector(root, ROOT_SIZE);
    }

    static ObjectRoot decode(final Ssz.Reader in) throws IOException {
      final SignType type = SignType.fromCode(in.uint8());
      return new ObjectRoot(type, in.vector(ROOT_SIZE));
    }
  }

  /**
   * The signing root the enclave computes, which the request's own {@code signingRoot} must equal.
   * Callers must not use it to fill {@code signingRoot}: the check would then always pass.
   */
  public static byte[] computeSigningRoot(final SignRequest request, final KeySettings settings) {
    final byte[] forkVersion = request.forkVersion();
    final byte[] gvr = request.genesisValidatorsRoot();
    final byte[] domain =
        switch (request.payload()) {
          case ObjectRoot o when o.type().genesisDomain() ->
              computeDomain(o.type().domainType(), settings.genesisForkVersion(), ZERO_ROOT);
          case ObjectRoot o -> computeDomain(o.type().domainType(), forkVersion, gvr);
          case BeaconBlockHeader _ -> computeDomain(BEACON_PROPOSER, forkVersion, gvr);
          case AttestationData _ -> computeDomain(BEACON_ATTESTER, forkVersion, gvr);
        };
    // compute_signing_root: the root of SigningData(object_root, domain)
    return SszHash.merkleize(request.payload().hashTreeRoot(), domain);
  }

  /** {@code compute_domain}: the domain type, then the first 28 bytes of the fork data root. */
  private static byte[] computeDomain(
      final byte[] domainType, final byte[] forkVersion, final byte[] genesisValidatorsRoot) {
    final byte[] forkDataRoot =
        SszHash.merkleize(SszHash.bytesChunk(forkVersion), genesisValidatorsRoot);
    final byte[] domain = new byte[ROOT_SIZE];
    System.arraycopy(domainType, 0, domain, 0, DOMAIN_TYPE_SIZE);
    System.arraycopy(forkDataRoot, 0, domain, DOMAIN_TYPE_SIZE, ROOT_SIZE - DOMAIN_TYPE_SIZE);
    return domain;
  }

  /** The request body; its size is {@link Protocol#maxRequestBodySize} of the opcode. */
  public static byte[] encode(final SignRequest request) {
    final Ssz.Writer out =
        Ssz.writeContainer()
            .vector(request.pubKey(), PUBLIC_KEY_SIZE)
            .vector(request.forkVersion(), FORK_VERSION_SIZE)
            .vector(request.genesisValidatorsRoot(), ROOT_SIZE);
    switch (request.payload()) {
      case ObjectRoot p -> p.encode(out);
      case BeaconBlockHeader p -> p.encode(out);
      case AttestationData p -> p.encode(out);
    }
    return out.vector(request.signingRoot(), SIGNING_ROOT_SIZE).toBytes();
  }

  /**
   * Throws {@link UnsupportedSignTypeException} for an unknown sign type, and {@link IOException}
   * for an opcode that does not sign or a body of the wrong size.
   */
  public static SignRequest decode(final int opcode, final byte[] body) throws IOException {
    final Ssz.Decoder<? extends SignPayload> payload =
        switch (opcode) {
          case Protocol.SIGN_OBJECT_ROOT -> ObjectRoot::decode;
          case Protocol.SIGN_BLOCK -> BeaconBlockHeader::decode;
          case Protocol.SIGN_ATTESTATION -> AttestationData::decode;
          default -> throw new IOException("Not a signing opcode: " + Protocol.opcodeName(opcode));
        };
    final String what = Protocol.opcodeName(opcode) + " request";
    // a malformed body is a BAD_REQUEST even when its sign type byte is unknown
    final int size = Protocol.maxRequestBodySize(opcode);
    Ssz.checkBody(body.length == size, what, body.length + " bytes, expected " + size);
    return Ssz.readContainer(
        body,
        what,
        in ->
            new SignRequest(
                in.vector(PUBLIC_KEY_SIZE),
                in.vector(FORK_VERSION_SIZE),
                in.vector(ROOT_SIZE),
                payload.decode(in),
                in.vector(SIGNING_ROOT_SIZE)));
  }
}
