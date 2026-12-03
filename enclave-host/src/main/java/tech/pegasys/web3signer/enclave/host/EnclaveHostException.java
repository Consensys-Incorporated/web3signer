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
package tech.pegasys.web3signer.enclave.host;

/**
 * Sealing or provisioning cannot go on because of its input or the enclave. The message is for the
 * user. Errors from the key release broker are not wrapped.
 */
public final class EnclaveHostException extends RuntimeException {
  public EnclaveHostException(final String message) {
    super(message);
  }

  public EnclaveHostException(final String message, final Throwable cause) {
    super(message, cause);
  }
}
