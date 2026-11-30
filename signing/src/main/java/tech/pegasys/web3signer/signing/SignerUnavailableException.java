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

/**
 * The service holding a signer's key is unreachable or cannot use the key, for example a stopped
 * enclave signer. This usually clears once that service is back. The message already includes the
 * cause's message.
 */
public class SignerUnavailableException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  /** The message is "Signer unavailable: " followed by {@link #describe} of the cause. */
  public SignerUnavailableException(final Throwable cause) {
    super("Signer unavailable: " + describe(cause), cause);
  }

  /**
   * The message of {@code e}, or its class name when it has none, followed by the message of its
   * deepest cause that has one.
   */
  public static String describe(final Throwable e) {
    final String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
    String rootCauseMessage = null;
    for (Throwable cause = e.getCause(); cause != null; cause = cause.getCause()) {
      if (cause.getMessage() != null) {
        rootCauseMessage = cause.getMessage();
      }
    }
    return rootCauseMessage == null ? message : message + ": " + rootCauseMessage;
  }
}
