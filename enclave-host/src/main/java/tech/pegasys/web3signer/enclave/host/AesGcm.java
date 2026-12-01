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

import tech.pegasys.web3signer.enclave.protocol.BorrowedAesKey;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/**
 * AES-256-GCM under one key with a fresh random nonce per seal, as used for sealed keys and the dev
 * data key.
 *
 * <p>One {@link Cipher} serves every call, and {@link #close()} clears the key from it. A new
 * cipher per call would leave a copy of the key and its expanded schedule on the heap each time.
 * Borrows the caller's key array, which must stay unchanged until {@link #close()}. Not
 * thread-safe.
 */
final class AesGcm implements AutoCloseable {
  static final int NONCE_SIZE = Protocol.SEALED_NONCE_SIZE;
  private static final int KEY_SIZE = 32;
  private static final int TAG_BITS = 128;
  private static final SecureRandom RANDOM = new SecureRandom();

  /** A nonce and the ciphertext with its tag. */
  @SuppressWarnings("ArrayRecordComponent")
  record Sealed(byte[] nonce, byte[] ciphertext) {}

  private final byte[] keyBytes;
  private final BorrowedAesKey key;
  private final Cipher gcm;
  private boolean closed;

  AesGcm(final byte[] key) {
    // the JCE would quietly use AES-128 or AES-192 for a shorter key
    if (key.length != KEY_SIZE) {
      throw new IllegalArgumentException("AES-256 needs a 32-byte key, not " + key.length);
    }
    this.keyBytes = key;
    this.key = new BorrowedAesKey(key);
    try {
      this.gcm = Cipher.getInstance("AES/GCM/NoPadding");
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("AES/GCM/NoPadding is not available", e);
    }
  }

  Sealed seal(final byte[] aad, final byte[] plaintext) {
    final byte[] nonce = randomNonce();
    try {
      init(Cipher.ENCRYPT_MODE, aad, nonce);
      return new Sealed(nonce, gcm.doFinal(plaintext));
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("AES-GCM encryption failed", e);
    }
  }

  /** Fails when the key, nonce or additional data don't match the ciphertext. */
  byte[] open(final byte[] aad, final Sealed sealed) throws GeneralSecurityException {
    // GCM accepts any nonce length, and would decrypt a malformed one differently
    if (sealed.nonce().length != NONCE_SIZE) {
      throw new IllegalArgumentException(
          "AES-GCM nonce must be 12 bytes, not " + sealed.nonce().length);
    }
    init(Cipher.DECRYPT_MODE, aad, sealed.nonce());
    return gcm.doFinal(sealed.ciphertext());
  }

  private void init(final int mode, final byte[] aad, final byte[] nonce)
      throws GeneralSecurityException {
    if (closed) {
      throw new IllegalStateException("AES-GCM is closed");
    }
    // the borrowed key was zeroed, e.g. its DataKey closed; sealing would be as good as plaintext
    if (Arrays.equals(keyBytes, new byte[KEY_SIZE])) {
      throw new IllegalStateException("The AES-GCM key is all zeros; was it closed?");
    }
    gcm.init(mode, key, new GCMParameterSpec(TAG_BITS, nonce));
    gcm.updateAAD(aad);
  }

  /**
   * Re-initialises the cipher with a zero key, which makes the JDK zero its copies of the old key.
   * In encrypt mode, because only that path also clears the copy GCM itself keeps.
   */
  @Override
  public void close() {
    if (closed) {
      return;
    }
    closed = true;
    try {
      gcm.init(
          Cipher.ENCRYPT_MODE,
          new BorrowedAesKey(new byte[KEY_SIZE]),
          new GCMParameterSpec(TAG_BITS, randomNonce()));
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("Cannot clear the AES-GCM key", e);
    }
  }

  private static byte[] randomNonce() {
    final byte[] nonce = new byte[NONCE_SIZE];
    RANDOM.nextBytes(nonce);
    return nonce;
  }
}
