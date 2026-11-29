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
package tech.pegasys.web3signer.enclave.signer;

import java.security.PrivateKey;

/**
 * Opens the release blob of one format, as sent by {@code UNWRAP_DEK}, with the enclave's one-time
 * release key. The format is the {@code Protocol.BLOB_FORMAT_*} of the request; {@link
 * SignerContext#unwrappers()} maps each supported one to its unwrapper.
 */
public interface DekUnwrapper {

  /**
   * Returns the 32-byte data key in {@code blob}.
   *
   * @throws UnwrapException for any failure, without a detail: the host carries the blob and could
   *     otherwise use the enclave as an oracle
   */
  byte[] unwrap(PrivateKey rsaKey, byte[] blob) throws UnwrapException;

  /** Any failure while unwrapping. Deliberately carries no detail and no cause. */
  final class UnwrapException extends Exception {
    private static final long serialVersionUID = 1L;

    public UnwrapException() {
      super("unwrap failed");
    }
  }
}
