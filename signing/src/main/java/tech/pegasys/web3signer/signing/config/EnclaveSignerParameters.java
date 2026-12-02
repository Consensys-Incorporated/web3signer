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

import tech.pegasys.web3signer.enclave.protocol.Protocol;

/** Settings of the experimental enclave signer key source. */
public interface EnclaveSignerParameters {
  boolean isEnabled();

  /** {@code vsock:<cid>:<port>} or {@code tcp:<host>:<port>}. */
  String getAddress();

  /**
   * Largest number of connections to the enclave signer, opened on demand. One is kept for the
   * status check and the rest limit the signing requests in flight, so it must be at least 2. The
   * enclave signer serves {@link Protocol#MAX_CONNECTIONS} and the host needs one to provision it,
   * so it must be fewer than that.
   */
  int getMaxConnections();

  /**
   * How long a request waits for a free connection, and the timeout of each connect, write and
   * read. Also caps the status check's shorter timeout. At least 1 ms.
   */
  int getRequestTimeoutMillis();
}
