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
package tech.pegasys.web3signer.enclave.signer.keys;

import static tech.pegasys.web3signer.enclave.protocol.Protocol.DEK_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.PUBLIC_KEY_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.SEALED_CIPHERTEXT_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.SEALED_NONCE_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.SECRET_KEY_SIZE;

import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.signer.BorrowedAesKey;
import tech.pegasys.web3signer.enclave.signer.Log;

import java.lang.foreign.MemorySegment;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Opens sealed keys: AES-256-GCM under the data key with the public key as additional data, then
 * {@code blst_sk_check}, then the derived public key must equal the entry's.
 *
 * <p>One {@link Cipher} serves every entry. Each {@code init} gets a new nonce and the same key,
 * for which the JDK keeps the expanded key schedule instead of computing it again. A new cipher per
 * entry would leave a copy of the key and of its schedule on the heap for each entry. GCM refuses
 * to reuse a nonce only when encrypting. Not thread-safe: one opener per {@code LOAD_KEYS}.
 *
 * <p>The opener holds no copy of the data key: {@link BorrowedAesKey} points at the caller's array,
 * which must stay unchanged while the opener is in use. The cipher keeps its own copy of the key
 * and the expanded key schedule; {@link #wipe()} replaces them.
 */
public final class SealedKeyOpener {
  private final Blst blst;
  private final Blst.Scratch scratch;
  private final BorrowedAesKey dek;
  private final Cipher gcm;
  private final byte[] secret = new byte[SECRET_KEY_SIZE];
  private final byte[] derived = new byte[PUBLIC_KEY_SIZE];

  public SealedKeyOpener(final Blst blst, final Blst.Scratch scratch, final byte[] dek) {
    this.blst = blst;
    this.scratch = scratch;
    this.dek = new BorrowedAesKey(dek);
    try {
      this.gcm = Cipher.getInstance("AES/GCM/NoPadding");
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("AES/GCM/NoPadding is not available", e);
    }
  }

  /**
   * Replaces the data key in the cipher by a zero key. The JDK's AES code keeps the last key and
   * its expanded schedule, and overwrites both with zeros when it is initialised with another key.
   * Call it when no more entries follow.
   */
  public void wipe() {
    try {
      gcm.init(
          Cipher.DECRYPT_MODE,
          new SecretKeySpec(new byte[DEK_SIZE], "AES"),
          new GCMParameterSpec(128, new byte[SEALED_NONCE_SIZE]));
    } catch (final GeneralSecurityException | RuntimeException e) {
      Log.warn("could not clear the cipher state");
    }
  }

  /**
   * Opens {@code key} into {@code scalar}.
   *
   * @return false when the entry is rejected; {@code scalar} is zeroed then
   */
  public boolean open(final SealedKey key, final MemorySegment scalar) {
    boolean opened = false;
    try {
      gcm.init(Cipher.DECRYPT_MODE, dek, new GCMParameterSpec(128, key.nonce()));
      gcm.updateAAD(key.pubKey());
      // 32 bytes of ciphertext and the tag give exactly 32 bytes, or an exception
      gcm.doFinal(key.ciphertext(), 0, SEALED_CIPHERTEXT_SIZE, secret, 0);
      blst.scalarFromBigEndian(secret, 0, scalar);
      if (blst.isValidSecretKey(scalar)) {
        blst.publicKey(scratch, scalar, derived, 0);
        opened = Arrays.equals(derived, key.pubKey());
      }
      return opened;
    } catch (final GeneralSecurityException e) {
      // a wrong tag or data key; a RuntimeException is a fault of the signer, not of the entry, and
      // ends the request with INTERNAL_ERROR
      return false;
    } finally {
      Arrays.fill(secret, (byte) 0);
      if (!opened) {
        scalar.fill((byte) 0);
      }
    }
  }
}
