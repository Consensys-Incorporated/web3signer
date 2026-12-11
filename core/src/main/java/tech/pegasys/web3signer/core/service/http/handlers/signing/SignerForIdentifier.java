/*
 * Copyright 2020 ConsenSys AG.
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
package tech.pegasys.web3signer.core.service.http.handlers.signing;

import tech.pegasys.web3signer.enclave.protocol.SignRequests;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.EnclaveBlsArtifactSigner;
import tech.pegasys.web3signer.signing.EthSecpArtifactSigner;

import java.util.Optional;
import java.util.function.Function;

import org.apache.tuweni.bytes.Bytes;

/**
 * This class wraps the {@link ArtifactSignerProvider} and provides a way to check if a signer is
 * available for a given identifier and to sign a message.
 */
public class SignerForIdentifier {
  private final ArtifactSignerProvider signerProvider;

  public SignerForIdentifier(final ArtifactSignerProvider signerProvider) {
    this.signerProvider = signerProvider;
  }

  /**
   * Sign data for given identifier
   *
   * @param identifier The identifier for which to sign data.
   * @param data String in hex format which is signed
   * @return Optional String of signature (in hex format). Empty if no signer available for given
   *     identifier
   * @throws IllegalArgumentException if data is invalid i.e. not a valid hex string, null or empty.
   */
  public Optional<String> sign(final String identifier, final Bytes data) {
    return signerProvider.getSigner(identifier).map(signer -> signer.sign(data).asHex());
  }

  /**
   * Sign data for a given identifier with a request-specific hashing preference.
   *
   * @param identifier The identifier for which to sign data.
   * @param data Data to sign.
   * @param applyHash Whether to apply Keccak-256 before signing.
   * @return Optional String of signature (in hex format). Empty if no signer is available.
   * @throws UnsupportedOperationException if applyHash is false and the resolved signer cannot sign
   *     a pre-computed digest.
   */
  public Optional<String> sign(final String identifier, final Bytes data, final boolean applyHash) {
    return signerProvider
        .getSigner(identifier)
        .map(
            signer -> {
              if (signer instanceof EthSecpArtifactSigner ethSecpSigner) {
                return ethSecpSigner.sign(data, applyHash).asHex();
              }
              if (!applyHash) {
                throw new UnsupportedOperationException(
                    "Signer for identifier does not support signing a pre-computed digest");
              }
              return signer.sign(data).asHex();
            });
  }

  /**
   * Sign an eth2 signing root for a given identifier. An enclave key signs the typed request
   * instead, because the enclave recomputes the root itself.
   *
   * @param identifier The identifier for which to sign data.
   * @param signingRoot The signing root that every other signer signs.
   * @param enclaveRequest Builds the typed request for the enclave key's public key; called only
   *     for an enclave key.
   * @return Optional String of signature (in hex format). Empty if no signer available for given
   *     identifier
   */
  public Optional<String> signEth2(
      final String identifier,
      final Bytes signingRoot,
      final Function<byte[], SignRequests.SignRequest> enclaveRequest) {
    return signerProvider
        .getSigner(identifier)
        .map(
            signer ->
                signer instanceof EnclaveBlsArtifactSigner enclaveSigner
                    ? enclaveSigner.sign(enclaveRequest).asHex()
                    : signer.sign(signingRoot).asHex());
  }

  /**
   * Checks whether a signer for the passed identifier is present
   *
   * @param identifier The identifier for which to sign data.
   * @return true is there's a signer for the corresponding identifier, otherwise false
   */
  public boolean isSignerAvailable(final String identifier) {
    return signerProvider.getSigner(identifier).isPresent();
  }
}
