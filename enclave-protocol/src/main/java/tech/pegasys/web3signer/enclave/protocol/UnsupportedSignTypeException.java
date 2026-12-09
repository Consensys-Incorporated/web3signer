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
package tech.pegasys.web3signer.enclave.protocol;

import java.io.IOException;

/**
 * A {@code SIGN_OBJECT_ROOT} whose sign type this signer does not know, likely from a newer client.
 * The signer answers {@code UNSUPPORTED} rather than {@code BAD_REQUEST}.
 */
public final class UnsupportedSignTypeException extends IOException {
  private static final long serialVersionUID = 1L;

  UnsupportedSignTypeException(final int code) {
    super("unsupported sign type " + code);
  }
}
