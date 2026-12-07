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

/** The enclave refused to sign because the key's sealed settings do not allow the request. */
public class EnclaveSigningRefusedException extends RuntimeException {
  private static final long serialVersionUID = 1L;
  private final String reason;

  /**
   * @param reason the enclave's message, fixed text that never depends on secret data
   */
  public EnclaveSigningRefusedException(final String reason) {
    super("Enclave signer refused to sign: " + reason);
    this.reason = reason;
  }

  /** The enclave's message. */
  public String reason() {
    return reason;
  }
}
