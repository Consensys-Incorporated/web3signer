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
import static tech.pegasys.web3signer.enclave.protocol.Protocol.PUBLIC_KEY_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.SIGNING_ROOT_SIZE;

import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.BeaconBlockHeader;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ValidatorRegistration;

import java.io.IOException;
import java.util.Objects;

/**
 * The signing requests: {@code SIGN} for an object root, and one opcode for each typed payload,
 * whose root the enclave computes from the payload. Each carries the signing root the caller
 * expects, which the enclave checks against its own.
 */
public final class SignRequests {
  private static final int FORK_VERSION_SIZE = 4;
  private static final int ROOT_SIZE = 32;
  private static final ByteVector ZERO_ROOT = ByteVector.zeros(ROOT_SIZE);

  static final ByteVector BEACON_PROPOSER = ByteVector.of(new byte[] {0, 0, 0, 0});
  static final ByteVector BEACON_ATTESTER = ByteVector.of(new byte[] {1, 0, 0, 0});
  static final ByteVector APPLICATION_BUILDER = ByteVector.of(new byte[] {0, 0, 0, 1});
  static final ByteVector PROPOSER_PREFERENCES_DOMAIN = ByteVector.of(new byte[] {0x0D, 0, 0, 0});

  private SignRequests() {}

  /**
   * A request to sign: the key, the fork fields of the network and what is signed. The fork fields
   * are ignored for a {@linkplain SignPayload#genesisDomain() genesis domain} payload, which the
   * enclave signs under the key's settings instead.
   *
   * @param signingRoot the root the caller computed, which the enclave compares with its own
   */
  public record SignRequest(
      ByteVector pubKey,
      ByteVector forkVersion,
      ByteVector genesisValidatorsRoot,
      SignPayload payload,
      ByteVector signingRoot) {

    public SignRequest {
      check(pubKey, PUBLIC_KEY_SIZE, "pubKey");
      check(forkVersion, FORK_VERSION_SIZE, "forkVersion");
      check(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot");
      Objects.requireNonNull(payload, "payload");
      check(signingRoot, SIGNING_ROOT_SIZE, "signingRoot");
    }

    /** The opcode of the request frame. */
    public int opcode() {
      return payload.opcode();
    }

    /** The domain of the signature, from the key's settings where the payload uses the genesis. */
    public ByteVector domain(final KeySettings settings) {
      return payload.genesisDomain()
          ? Eth2Containers.domain(payload.domainType(), settings.genesisForkVersion(), ZERO_ROOT)
          : Eth2Containers.domain(payload.domainType(), forkVersion, genesisValidatorsRoot);
    }
  }

  /** What a request signs. */
  public sealed interface SignPayload
      permits BeaconBlockHeader,
          AttestationData,
          ValidatorRegistration,
          ProposerPreferences,
          ObjectRoot {

    /** The root of the object that is signed. */
    ByteVector hashTreeRoot();

    /** The opcode of the request frame. */
    int opcode();

    ByteVector domainType();

    /**
     * Whether the domain uses the key's genesis fork version and a zero root, not the request's.
     */
    default boolean genesisDomain() {
      return false;
    }
  }

  /** The {@code SIGN} payload: the caller computed the object root, the enclave the domain. */
  public record ObjectRoot(SignType type, ByteVector root) implements SignPayload {

    public ObjectRoot {
      Objects.requireNonNull(type, "type");
      check(root, ROOT_SIZE, "root");
    }

    @Override
    public ByteVector hashTreeRoot() {
      return root;
    }

    @Override
    public int opcode() {
      return Protocol.SIGN;
    }

    @Override
    public ByteVector domainType() {
      return type.domainType();
    }

    @Override
    public boolean genesisDomain() {
      return type.genesisDomain();
    }

    void encode(final Ssz.Writer out) {
      out.uint8(type.code()).vector(root);
    }

    static ObjectRoot decode(final Ssz.Reader in) throws IOException {
      final SignType type = SignType.fromCode(in.uint8());
      return new ObjectRoot(type, in.byteVector(ROOT_SIZE));
    }
  }

  /**
   * The signing root the enclave computes, which the request's own {@code signingRoot} must equal.
   */
  public static ByteVector computeSigningRoot(
      final SignRequest request, final KeySettings settings) {
    return Eth2Containers.signingRoot(request.payload().hashTreeRoot(), request.domain(settings));
  }

  /** The request body; its size is {@link Protocol#maxRequestBodySize} of the opcode. */
  public static byte[] encode(final SignRequest request) {
    final Ssz.Writer out =
        Ssz.writeContainer()
            .vector(request.pubKey())
            .vector(request.forkVersion())
            .vector(request.genesisValidatorsRoot());
    switch (request.payload()) {
      case ObjectRoot p -> p.encode(out);
      case BeaconBlockHeader p -> p.encode(out);
      case AttestationData p -> p.encode(out);
      case ValidatorRegistration p -> p.encode(out);
      case ProposerPreferences p -> p.encode(out);
    }
    return out.vector(request.signingRoot()).toBytes();
  }

  /** Throws {@link IOException} for an unknown opcode or type, or a body of the wrong size. */
  public static SignRequest decode(final int opcode, final byte[] body) throws IOException {
    final Ssz.Decoder<? extends SignPayload> payload =
        switch (opcode) {
          case Protocol.SIGN -> ObjectRoot::decode;
          case Protocol.SIGN_BLOCK -> BeaconBlockHeader::decode;
          case Protocol.SIGN_ATTESTATION -> AttestationData::decode;
          case Protocol.SIGN_VALIDATOR_REGISTRATION -> ValidatorRegistration::decode;
          case Protocol.SIGN_PROPOSER_PREFERENCES -> ProposerPreferences::decode;
          default -> throw new IOException("Not a signing opcode: " + Protocol.opcodeName(opcode));
        };
    return Ssz.readContainer(
        body,
        Protocol.opcodeName(opcode) + " request",
        in ->
            new SignRequest(
                in.byteVector(PUBLIC_KEY_SIZE),
                in.byteVector(FORK_VERSION_SIZE),
                in.byteVector(ROOT_SIZE),
                payload.decode(in),
                in.byteVector(SIGNING_ROOT_SIZE)));
  }
}
