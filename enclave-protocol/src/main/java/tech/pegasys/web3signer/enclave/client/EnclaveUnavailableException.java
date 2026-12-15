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
package tech.pegasys.web3signer.enclave.client;

/** The enclave signer could not be reached, timed out, or broke the protocol. */
public class EnclaveUnavailableException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  private final boolean permanent;

  public EnclaveUnavailableException(final String message) {
    super(message);
    this.permanent = false;
  }

  public EnclaveUnavailableException(final String message, final Throwable cause) {
    this(message, cause, false);
  }

  public EnclaveUnavailableException(
      final String message, final Throwable cause, final boolean permanent) {
    super(message, cause);
    this.permanent = permanent;
  }

  /**
   * Whether waiting and trying again cannot help: a connect failed for a reason other than a
   * refusal, a timeout or a reset, such as a missing vsock driver, a denied permission or a host
   * name that does not resolve, or the enclave signer refused the client certificate. False when
   * the enclave may just not be up yet, and whenever the reason is not known.
   */
  public boolean isPermanent() {
    return permanent;
  }
}
