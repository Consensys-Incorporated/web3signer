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
package tech.pegasys.web3signer.signing.config;

import static com.google.common.base.Preconditions.checkArgument;

import tech.pegasys.web3signer.enclave.protocol.Protocol;
import tech.pegasys.web3signer.enclave.transport.EnclaveAddress;

import java.nio.file.Path;
import java.util.Optional;

/** Settings of the experimental enclave signer key source. */
public interface EnclaveSignerParameters {
  int DEFAULT_MAX_CONNECTIONS = 32;
  int MAX_CONNECTIONS_LIMIT = Protocol.MAX_CONNECTIONS - 1;
  int DEFAULT_REQUEST_TIMEOUT_MILLIS = 2000;

  boolean isEnabled();

  /** {@code vsock:<cid>:<port>} or {@code tcp:<host>:<port>}. */
  String getAddress();

  /**
   * Largest number of signing connections to the enclave signer, opened on demand. One is kept for
   * the status check and the rest limit the signing requests in flight, so it must be at least 2.
   * The enclave signer serves {@link Protocol#MAX_CONNECTIONS} and Web3Signer needs one more to
   * monitor and provision it, so it must be fewer than that.
   */
  int getMaxConnections();

  /**
   * How long a request waits for a free connection, and the timeout of each connect, write and
   * read. Also caps the status check's shorter timeout. At least 1 ms.
   */
  int getRequestTimeoutMillis();

  /** Keystore (PKCS#12 or JKS) with the client certificate that the trust certificate accepts. */
  Path getTlsKeyStoreFile();

  /** File whose first line is the password of {@link #getTlsKeyStoreFile()}. */
  Path getTlsKeyStorePasswordFile();

  /** Key bundle written by {@code web3signer enclave seal}, which Web3Signer provisions. */
  Path getBundleFile();

  /**
   * Whether to check first that this principal cannot release the data key without the enclave's
   * evidence; empty for the default: true for bundles sealed with AWS KMS, false otherwise.
   */
  Optional<Boolean> getVerifyKeyPolicy();

  /** Master key file for a bundle sealed with the dev platform; null for none. */
  Path getDevMasterKeyFile();

  /** Fails with an {@link IllegalArgumentException} when the address does not parse. */
  default void validateAddress() {
    EnclaveAddress.parseConnect(getAddress());
  }

  /** Fails with an {@link IllegalArgumentException} outside 2 to {@link #MAX_CONNECTIONS_LIMIT}. */
  default void validateMaxConnections() {
    checkArgument(
        getMaxConnections() >= 2,
        "Enclave signer max connections must be at least 2, one for the status check: %s",
        getMaxConnections());
    // past its limit the enclave signer drops connections, and Web3Signer needs one to provision it
    checkArgument(
        getMaxConnections() <= MAX_CONNECTIONS_LIMIT,
        "Enclave signer max connections must be at most %s, one fewer than the enclave signer"
            + " serves, which leaves one for provisioning: %s",
        MAX_CONNECTIONS_LIMIT,
        getMaxConnections());
  }

  /** Fails with an {@link IllegalArgumentException} when under 1 ms. */
  default void validateRequestTimeout() {
    checkArgument(
        getRequestTimeoutMillis() >= 1,
        "Enclave signer request timeout must be at least 1 ms: %s",
        getRequestTimeoutMillis());
  }

  /**
   * Fails with an {@link IllegalArgumentException} when the TLS keystore does not load or holds no
   * client identity.
   */
  default void validateTls() {
    EnclaveTlsContexts.provisioner(getTlsKeyStoreFile(), getTlsKeyStorePasswordFile());
  }
}
