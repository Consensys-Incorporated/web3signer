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

import javax.crypto.SecretKey;

/**
 * An AES key over bytes the caller owns. Unlike {@code SecretKeySpec} it keeps no copy of them, and
 * the copy of a {@code SecretKeySpec} cannot be zeroed. The caller must leave the bytes unchanged
 * while the key is in use and zeroes them itself.
 *
 * <p>{@link #getEncoded()} still returns a copy, as its contract requires. The JDK's AES-GCM and
 * AES-CBC decryption zero that copy after the key setup.
 */
public final class BorrowedAesKey implements SecretKey {
  private static final long serialVersionUID = 1L;

  private final byte[] bytes;

  public BorrowedAesKey(final byte[] bytes) {
    this.bytes = bytes;
  }

  @Override
  public String getAlgorithm() {
    return "AES";
  }

  @Override
  public String getFormat() {
    return "RAW";
  }

  @Override
  public byte[] getEncoded() {
    return bytes.clone();
  }
}
