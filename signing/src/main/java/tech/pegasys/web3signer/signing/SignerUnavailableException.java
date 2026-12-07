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

import java.util.Objects;

import com.google.common.base.Throwables;

/**
 * The service holding a signer's key is unreachable or cannot use the key, for example a stopped
 * enclave signer. This usually clears once that service is back or, for a key the service no longer
 * holds, once the next reload removes the signer. The message already includes the cause's message.
 */
public class SignerUnavailableException extends RuntimeException {
  /** What callers are told; the cause is for the operator. */
  public static final String MESSAGE = "Signer unavailable";

  /**
   * The message is "Signer unavailable: " followed by {@link #messageWithRootCause} of the cause.
   */
  public SignerUnavailableException(final Throwable cause) {
    super(MESSAGE + ": " + messageWithRootCause(cause), cause);
  }

  /**
   * The message of {@code e}, or its class name when it has none, followed by its root cause's
   * message when there is one.
   */
  public static String messageWithRootCause(final Throwable e) {
    final String message = Objects.toString(e.getMessage(), e.getClass().getSimpleName());
    final String rootMessage = Throwables.getRootCause(e).getMessage();
    return e.getCause() == null || rootMessage == null ? message : message + ": " + rootMessage;
  }
}
