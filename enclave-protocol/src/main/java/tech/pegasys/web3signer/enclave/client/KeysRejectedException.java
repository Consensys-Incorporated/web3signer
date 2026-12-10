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

import tech.pegasys.web3signer.enclave.protocol.Messages.KeysRejected;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

/**
 * A {@code LOAD_KEYS} answered {@code KEYS_REJECTED}. The request's valid entries were added, so
 * the keys it counts as loaded are in the enclave.
 */
public final class KeysRejectedException extends EnclaveException {
  private static final long serialVersionUID = 1L;
  private final transient KeysRejected counts;

  public KeysRejectedException(final String operation, final KeysRejected counts) {
    super(Protocol.KEYS_REJECTED, operation, counts.toString());
    this.counts = counts;
  }

  /** What the refused request did with its entries. */
  public KeysRejected counts() {
    return counts;
  }
}
