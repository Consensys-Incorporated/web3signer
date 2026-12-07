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
package tech.pegasys.web3signer.signing;

import static com.google.common.base.Preconditions.checkArgument;

import tech.pegasys.teku.bls.BLSSignature;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.client.EnclaveException;
import tech.pegasys.web3signer.enclave.client.EnclaveUnavailableException;
import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;

import java.util.Arrays;

import org.apache.tuweni.bytes.Bytes;

/**
 * A BLS signer whose secret key lives in an enclave signer. Read-only: the key cannot be deleted or
 * replaced through Web3Signer.
 */
public class EnclaveBlsArtifactSigner implements ArtifactSigner {
  private final EnclaveClient client;
  private final byte[] publicKey;
  private final String identifier;

  /**
   * A signer for {@code publicKey} that signs through {@code client}.
   *
   * @throws IllegalArgumentException when the public key is not 48 bytes
   */
  public EnclaveBlsArtifactSigner(final EnclaveClient client, final byte[] publicKey) {
    checkArgument(
        publicKey.length == Protocol.PUBLIC_KEY_SIZE,
        "BLS public key must be %s bytes, not %s",
        Protocol.PUBLIC_KEY_SIZE,
        publicKey.length);
    this.client = client;
    this.publicKey = publicKey.clone();
    this.identifier = Bytes.wrap(publicKey).toHexString();
  }

  @Override
  public String getIdentifier() {
    return identifier;
  }

  /**
   * Enclave keys sign typed eth2 requests only. The signing extension and other raw callers get
   * {@link UnsupportedOperationException}.
   *
   * @throws UnsupportedOperationException always
   */
  @Override
  public BlsArtifactSignature sign(final Bytes message) {
    throw new UnsupportedOperationException("Enclave keys sign typed eth2 signing requests only");
  }

  /**
   * Signs a typed request. The enclave computes the signing root itself and checks the request
   * against the key's settings.
   *
   * @throws IllegalArgumentException when the request names another key than this signer's
   * @throws EnclaveSigningRefusedException when the key's settings forbid the request
   * @throws SignerUnavailableException when the enclave signer cannot be reached, times out, does
   *     not hold the key, or holds no keys yet (an enclave signer restarted but not provisioned)
   * @throws EnclaveException when the enclave signer refuses for any other reason, for example
   *     {@code SIGNING_ROOT_MISMATCH} or {@code BAD_REQUEST}
   */
  public BlsArtifactSignature sign(final SignRequest request) {
    checkArgument(
        Arrays.equals(publicKey, request.pubKey().toArray()),
        "The request is for another key than this one");
    final byte[] signature;
    try {
      signature = client.sign(request);
    } catch (final EnclaveUnavailableException e) {
      throw new SignerUnavailableException(e);
    } catch (final EnclaveException e) {
      if (e.result() == Protocol.NOT_ALLOWED) {
        throw new EnclaveSigningRefusedException(e.detail());
      }
      if (e.result() == Protocol.RESOURCE_UNAVAILABLE || e.result() == Protocol.NOT_INITIALIZED) {
        throw new SignerUnavailableException(e);
      }
      throw e;
    }
    // lazy, so the signature isn't decompressed
    return new BlsArtifactSignature(BLSSignature.fromBytesCompressed(Bytes.wrap(signature)));
  }

  @Override
  public KeyType getKeyType() {
    return KeyType.BLS;
  }

  /** The key lives in the enclave signer, so deleting it here would only stop it signing. */
  @Override
  public boolean isDeletable() {
    return false;
  }

  @Override
  public boolean equals(final Object o) {
    return o instanceof EnclaveBlsArtifactSigner other && identifier.equals(other.identifier);
  }

  @Override
  public int hashCode() {
    return identifier.hashCode();
  }

  @Override
  public String toString() {
    return "EnclaveBlsArtifactSigner{" + identifier + "}";
  }
}
