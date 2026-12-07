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

import static tech.pegasys.web3signer.enclave.protocol.Protocol.PUBLIC_KEY_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.SIGNING_ROOT_SIZE;

import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.AttestationData;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.BeaconBlockHeader;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ProposerPreferences;
import tech.pegasys.web3signer.enclave.protocol.Eth2Containers.ValidatorRegistration;

import java.io.IOException;
import java.util.Arrays;
import java.util.Objects;

/**
 * The signing requests: {@code SIGN} for an object root, and one opcode for each typed message,
 * whose root the enclave computes from the message. Each carries the signing root the caller
 * expects, which the enclave checks against its own. Byte arrays are copied in and out and compared
 * by content.
 */
public final class SignRequests {
  private static final int FORK_VERSION_SIZE = 4;
  private static final int ROOT_SIZE = 32;
  private static final byte[] ZERO_ROOT = new byte[ROOT_SIZE];
  private static final byte[] BEACON_PROPOSER = {0, 0, 0, 0};
  private static final byte[] BEACON_ATTESTER = {1, 0, 0, 0};
  private static final byte[] APPLICATION_BUILDER = {0, 0, 0, 1};
  private static final byte[] PROPOSER_PREFERENCES_DOMAIN = {0x0D, 0, 0, 0};

  private SignRequests() {}

  /** A request to sign, with the key and the signing root the caller expects. */
  public sealed interface SignRequest
      permits SignBlock,
          SignAttestation,
          SignValidatorRegistration,
          SignProposerPreferences,
          SignObjectRoot {
    byte[] pubKey();

    /** The root the caller computed, which the enclave compares with its own. */
    byte[] signingRoot();

    /** The opcode of the request frame. */
    int opcode();

    /** The root of the object that is signed. */
    byte[] objectRoot();

    /** The domain of the signature, from the key's settings where the type uses the genesis. */
    byte[] domain(KeySettings settings);
  }

  @SuppressWarnings("ArrayRecordComponent")
  public record SignBlock(
      byte[] pubKey,
      byte[] forkVersion,
      byte[] genesisValidatorsRoot,
      BeaconBlockHeader header,
      byte[] signingRoot)
      implements SignRequest {

    public SignBlock {
      pubKey = copyOf(pubKey, PUBLIC_KEY_SIZE, "pubKey");
      forkVersion = copyOf(forkVersion, FORK_VERSION_SIZE, "forkVersion");
      genesisValidatorsRoot = copyOf(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot");
      Objects.requireNonNull(header, "header");
      signingRoot = copyOf(signingRoot, SIGNING_ROOT_SIZE, "signingRoot");
    }

    @Override
    public byte[] pubKey() {
      return pubKey.clone();
    }

    @Override
    public byte[] forkVersion() {
      return forkVersion.clone();
    }

    @Override
    public byte[] genesisValidatorsRoot() {
      return genesisValidatorsRoot.clone();
    }

    @Override
    public byte[] signingRoot() {
      return signingRoot.clone();
    }

    @Override
    public int opcode() {
      return Protocol.SIGN_BLOCK;
    }

    @Override
    public byte[] objectRoot() {
      return header.hashTreeRoot();
    }

    @Override
    public byte[] domain(final KeySettings settings) {
      return Eth2Containers.domain(BEACON_PROPOSER, forkVersion, genesisValidatorsRoot);
    }

    @Override
    public boolean equals(final Object other) {
      return other instanceof SignBlock that
          && Arrays.equals(pubKey, that.pubKey)
          && Arrays.equals(forkVersion, that.forkVersion)
          && Arrays.equals(genesisValidatorsRoot, that.genesisValidatorsRoot)
          && header.equals(that.header)
          && Arrays.equals(signingRoot, that.signingRoot);
    }

    @Override
    public int hashCode() {
      return Objects.hash(
          Arrays.hashCode(pubKey),
          Arrays.hashCode(forkVersion),
          Arrays.hashCode(genesisValidatorsRoot),
          header,
          Arrays.hashCode(signingRoot));
    }
  }

  @SuppressWarnings("ArrayRecordComponent")
  public record SignAttestation(
      byte[] pubKey,
      byte[] forkVersion,
      byte[] genesisValidatorsRoot,
      AttestationData data,
      byte[] signingRoot)
      implements SignRequest {

    public SignAttestation {
      pubKey = copyOf(pubKey, PUBLIC_KEY_SIZE, "pubKey");
      forkVersion = copyOf(forkVersion, FORK_VERSION_SIZE, "forkVersion");
      genesisValidatorsRoot = copyOf(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot");
      Objects.requireNonNull(data, "data");
      signingRoot = copyOf(signingRoot, SIGNING_ROOT_SIZE, "signingRoot");
    }

    @Override
    public byte[] pubKey() {
      return pubKey.clone();
    }

    @Override
    public byte[] forkVersion() {
      return forkVersion.clone();
    }

    @Override
    public byte[] genesisValidatorsRoot() {
      return genesisValidatorsRoot.clone();
    }

    @Override
    public byte[] signingRoot() {
      return signingRoot.clone();
    }

    @Override
    public int opcode() {
      return Protocol.SIGN_ATTESTATION;
    }

    @Override
    public byte[] objectRoot() {
      return data.hashTreeRoot();
    }

    @Override
    public byte[] domain(final KeySettings settings) {
      return Eth2Containers.domain(BEACON_ATTESTER, forkVersion, genesisValidatorsRoot);
    }

    @Override
    public boolean equals(final Object other) {
      return other instanceof SignAttestation that
          && Arrays.equals(pubKey, that.pubKey)
          && Arrays.equals(forkVersion, that.forkVersion)
          && Arrays.equals(genesisValidatorsRoot, that.genesisValidatorsRoot)
          && data.equals(that.data)
          && Arrays.equals(signingRoot, that.signingRoot);
    }

    @Override
    public int hashCode() {
      return Objects.hash(
          Arrays.hashCode(pubKey),
          Arrays.hashCode(forkVersion),
          Arrays.hashCode(genesisValidatorsRoot),
          data,
          Arrays.hashCode(signingRoot));
    }
  }

  /** Signed under the key's genesis fork version, so it carries no fork fields. */
  @SuppressWarnings("ArrayRecordComponent")
  public record SignValidatorRegistration(
      byte[] pubKey, ValidatorRegistration registration, byte[] signingRoot)
      implements SignRequest {

    public SignValidatorRegistration {
      pubKey = copyOf(pubKey, PUBLIC_KEY_SIZE, "pubKey");
      Objects.requireNonNull(registration, "registration");
      signingRoot = copyOf(signingRoot, SIGNING_ROOT_SIZE, "signingRoot");
    }

    @Override
    public byte[] pubKey() {
      return pubKey.clone();
    }

    @Override
    public byte[] signingRoot() {
      return signingRoot.clone();
    }

    @Override
    public int opcode() {
      return Protocol.SIGN_VALIDATOR_REGISTRATION;
    }

    @Override
    public byte[] objectRoot() {
      return registration.hashTreeRoot();
    }

    @Override
    public byte[] domain(final KeySettings settings) {
      return Eth2Containers.domain(APPLICATION_BUILDER, settings.genesisForkVersion(), ZERO_ROOT);
    }

    @Override
    public boolean equals(final Object other) {
      return other instanceof SignValidatorRegistration that
          && Arrays.equals(pubKey, that.pubKey)
          && registration.equals(that.registration)
          && Arrays.equals(signingRoot, that.signingRoot);
    }

    @Override
    public int hashCode() {
      return Objects.hash(Arrays.hashCode(pubKey), registration, Arrays.hashCode(signingRoot));
    }
  }

  @SuppressWarnings("ArrayRecordComponent")
  public record SignProposerPreferences(
      byte[] pubKey,
      byte[] forkVersion,
      byte[] genesisValidatorsRoot,
      ProposerPreferences preferences,
      byte[] signingRoot)
      implements SignRequest {

    public SignProposerPreferences {
      pubKey = copyOf(pubKey, PUBLIC_KEY_SIZE, "pubKey");
      forkVersion = copyOf(forkVersion, FORK_VERSION_SIZE, "forkVersion");
      genesisValidatorsRoot = copyOf(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot");
      Objects.requireNonNull(preferences, "preferences");
      signingRoot = copyOf(signingRoot, SIGNING_ROOT_SIZE, "signingRoot");
    }

    @Override
    public byte[] pubKey() {
      return pubKey.clone();
    }

    @Override
    public byte[] forkVersion() {
      return forkVersion.clone();
    }

    @Override
    public byte[] genesisValidatorsRoot() {
      return genesisValidatorsRoot.clone();
    }

    @Override
    public byte[] signingRoot() {
      return signingRoot.clone();
    }

    @Override
    public int opcode() {
      return Protocol.SIGN_PROPOSER_PREFERENCES;
    }

    @Override
    public byte[] objectRoot() {
      return preferences.hashTreeRoot();
    }

    @Override
    public byte[] domain(final KeySettings settings) {
      return Eth2Containers.domain(PROPOSER_PREFERENCES_DOMAIN, forkVersion, genesisValidatorsRoot);
    }

    @Override
    public boolean equals(final Object other) {
      return other instanceof SignProposerPreferences that
          && Arrays.equals(pubKey, that.pubKey)
          && Arrays.equals(forkVersion, that.forkVersion)
          && Arrays.equals(genesisValidatorsRoot, that.genesisValidatorsRoot)
          && preferences.equals(that.preferences)
          && Arrays.equals(signingRoot, that.signingRoot);
    }

    @Override
    public int hashCode() {
      return Objects.hash(
          Arrays.hashCode(pubKey),
          Arrays.hashCode(forkVersion),
          Arrays.hashCode(genesisValidatorsRoot),
          preferences,
          Arrays.hashCode(signingRoot));
    }
  }

  /** The {@code SIGN} request: the caller computed the object root, the enclave the domain. */
  @SuppressWarnings("ArrayRecordComponent")
  public record SignObjectRoot(
      byte[] pubKey,
      SignType type,
      byte[] forkVersion,
      byte[] genesisValidatorsRoot,
      byte[] objectRoot,
      byte[] signingRoot)
      implements SignRequest {

    public SignObjectRoot {
      pubKey = copyOf(pubKey, PUBLIC_KEY_SIZE, "pubKey");
      Objects.requireNonNull(type, "type");
      forkVersion = copyOf(forkVersion, FORK_VERSION_SIZE, "forkVersion");
      genesisValidatorsRoot = copyOf(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot");
      objectRoot = copyOf(objectRoot, ROOT_SIZE, "objectRoot");
      signingRoot = copyOf(signingRoot, SIGNING_ROOT_SIZE, "signingRoot");
    }

    @Override
    public byte[] pubKey() {
      return pubKey.clone();
    }

    @Override
    public byte[] forkVersion() {
      return forkVersion.clone();
    }

    @Override
    public byte[] genesisValidatorsRoot() {
      return genesisValidatorsRoot.clone();
    }

    @Override
    public byte[] objectRoot() {
      return objectRoot.clone();
    }

    @Override
    public byte[] signingRoot() {
      return signingRoot.clone();
    }

    @Override
    public int opcode() {
      return Protocol.SIGN;
    }

    @Override
    public byte[] domain(final KeySettings settings) {
      return type.genesisDomain()
          ? Eth2Containers.domain(type.domainType(), settings.genesisForkVersion(), ZERO_ROOT)
          : Eth2Containers.domain(type.domainType(), forkVersion, genesisValidatorsRoot);
    }

    @Override
    public boolean equals(final Object other) {
      return other instanceof SignObjectRoot that
          && type == that.type
          && Arrays.equals(pubKey, that.pubKey)
          && Arrays.equals(forkVersion, that.forkVersion)
          && Arrays.equals(genesisValidatorsRoot, that.genesisValidatorsRoot)
          && Arrays.equals(objectRoot, that.objectRoot)
          && Arrays.equals(signingRoot, that.signingRoot);
    }

    @Override
    public int hashCode() {
      return Objects.hash(
          type,
          Arrays.hashCode(pubKey),
          Arrays.hashCode(forkVersion),
          Arrays.hashCode(genesisValidatorsRoot),
          Arrays.hashCode(objectRoot),
          Arrays.hashCode(signingRoot));
    }
  }

  /**
   * The signing root the enclave computes, which the request's own {@code signingRoot} must equal.
   */
  public static byte[] computeSigningRoot(final SignRequest request, final KeySettings settings) {
    return Eth2Containers.signingRoot(request.objectRoot(), request.domain(settings));
  }

  /** The request body; its size is {@link Protocol#maxRequestBodySize} of the opcode. */
  public static byte[] encode(final SignRequest request) {
    final Ssz.Writer out = Ssz.writeContainer().vector(request.pubKey(), PUBLIC_KEY_SIZE);
    switch (request) {
      case SignBlock r -> {
        forkFields(out, r.forkVersion(), r.genesisValidatorsRoot());
        r.header().encode(out);
      }
      case SignAttestation r -> {
        forkFields(out, r.forkVersion(), r.genesisValidatorsRoot());
        r.data().encode(out);
      }
      case SignValidatorRegistration r -> r.registration().encode(out);
      case SignProposerPreferences r -> {
        forkFields(out, r.forkVersion(), r.genesisValidatorsRoot());
        r.preferences().encode(out);
      }
      case SignObjectRoot r -> {
        out.uint8(r.type().code());
        forkFields(out, r.forkVersion(), r.genesisValidatorsRoot());
        out.vector(r.objectRoot(), ROOT_SIZE);
      }
    }
    return out.vector(request.signingRoot(), SIGNING_ROOT_SIZE).toBytes();
  }

  /** Throws {@link IOException} for an unknown opcode or type, or a body of the wrong size. */
  public static SignRequest decode(final int opcode, final byte[] body) throws IOException {
    final String what = Protocol.opcodeName(opcode) + " request";
    return switch (opcode) {
      case Protocol.SIGN ->
          Ssz.readContainer(
              body,
              what,
              in -> {
                final byte[] pubKey = in.vector(PUBLIC_KEY_SIZE);
                final SignType type = SignType.fromCode(in.uint8());
                return new SignObjectRoot(
                    pubKey,
                    type,
                    in.vector(FORK_VERSION_SIZE),
                    in.vector(ROOT_SIZE),
                    in.vector(ROOT_SIZE),
                    in.vector(SIGNING_ROOT_SIZE));
              });
      case Protocol.SIGN_BLOCK ->
          Ssz.readContainer(
              body,
              what,
              in ->
                  new SignBlock(
                      in.vector(PUBLIC_KEY_SIZE),
                      in.vector(FORK_VERSION_SIZE),
                      in.vector(ROOT_SIZE),
                      BeaconBlockHeader.decode(in),
                      in.vector(SIGNING_ROOT_SIZE)));
      case Protocol.SIGN_ATTESTATION ->
          Ssz.readContainer(
              body,
              what,
              in ->
                  new SignAttestation(
                      in.vector(PUBLIC_KEY_SIZE),
                      in.vector(FORK_VERSION_SIZE),
                      in.vector(ROOT_SIZE),
                      AttestationData.decode(in),
                      in.vector(SIGNING_ROOT_SIZE)));
      case Protocol.SIGN_VALIDATOR_REGISTRATION ->
          Ssz.readContainer(
              body,
              what,
              in ->
                  new SignValidatorRegistration(
                      in.vector(PUBLIC_KEY_SIZE),
                      ValidatorRegistration.decode(in),
                      in.vector(SIGNING_ROOT_SIZE)));
      case Protocol.SIGN_PROPOSER_PREFERENCES ->
          Ssz.readContainer(
              body,
              what,
              in ->
                  new SignProposerPreferences(
                      in.vector(PUBLIC_KEY_SIZE),
                      in.vector(FORK_VERSION_SIZE),
                      in.vector(ROOT_SIZE),
                      ProposerPreferences.decode(in),
                      in.vector(SIGNING_ROOT_SIZE)));
      default -> throw new IOException("Not a signing opcode: " + Protocol.opcodeName(opcode));
    };
  }

  private static void forkFields(
      final Ssz.Writer out, final byte[] forkVersion, final byte[] genesisValidatorsRoot) {
    out.vector(forkVersion, FORK_VERSION_SIZE).vector(genesisValidatorsRoot, ROOT_SIZE);
  }

  private static byte[] copyOf(final byte[] value, final int size, final String name) {
    Objects.requireNonNull(value, name);
    if (value.length != size) {
      throw new IllegalArgumentException(name + " is " + value.length + " bytes, expected " + size);
    }
    return value.clone();
  }
}
