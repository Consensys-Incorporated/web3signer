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
import static tech.pegasys.web3signer.enclave.protocol.Protocol.SEALED_CIPHERTEXT_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.SECRET_KEY_SIZE;

import tech.pegasys.web3signer.enclave.protocol.BorrowedAesKey;
import tech.pegasys.web3signer.enclave.protocol.Messages.KeyLoadCounts;
import tech.pegasys.web3signer.enclave.protocol.Messages.SealedKey;
import tech.pegasys.web3signer.enclave.signer.Log;
import tech.pegasys.web3signer.enclave.signer.keys.KeyTable.OpenedKey;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Loads sealed keys into a {@link KeyTable}. An entry is opened with AES-256-GCM under the data key
 * with its public key and settings as additional data, then {@code blst_sk_check}, then the public
 * key derived from the secret must equal the entry's. Opened scalars are collected in a staging
 * segment and go into the table in one call, so that a batch is added whole or not at all. The
 * staging segment, the plaintext and the data key's cipher state are wiped when the load ends.
 *
 * <p>One {@link Cipher} serves every entry. Each {@code init} gets a new nonce and the same key,
 * for which the JDK keeps the expanded key schedule instead of computing it again. A new cipher per
 * entry would leave a copy of the key and of its schedule on the heap for each entry. GCM refuses
 * to reuse a nonce only when encrypting. Not thread-safe: one loader per {@code LOAD_KEYS}.
 *
 * <p>Borrows the caller's data key array, which must stay unchanged until {@link #load} returns;
 * {@code wipe} clears the cipher's copy.
 */
public final class KeyLoader {
  private final Blst blst;
  private final KeyTable keys;
  private final BorrowedAesKey dek;
  private final Cipher gcm;
  private final byte[] secret = new byte[SECRET_KEY_SIZE];

  /** The nonce of the last entry that went into the cipher; null while it never held the key. */
  private byte[] lastNonce;

  public KeyLoader(final Blst blst, final KeyTable keys, final byte[] dek) {
    this.blst = blst;
    this.keys = keys;
    this.dek = new BorrowedAesKey(dek);
    try {
      this.gcm = Cipher.getInstance("AES/GCM/NoPadding");
    } catch (final GeneralSecurityException e) {
      throw new IllegalStateException("AES/GCM/NoPadding is not available", e);
    }
  }

  /**
   * Opens {@code entries} and adds the valid ones to the table. Every entry is opened and checked,
   * a duplicate included: a key the table already holds, or that an earlier entry of the same call
   * opened, is a duplicate when its entry opens, and rejected otherwise. An entry that does not
   * open does not claim its key, so it cannot keep a valid entry for the same key out.
   *
   * @return how many keys were added, were duplicates, and were rejected
   * @throws KeyTable.LimitReachedException if the table would hold more than {@code MAX_KEYS} keys
   */
  public KeyLoadCounts load(final List<SealedKey> entries) throws KeyTable.LimitReachedException {
    try (Arena staging = Arena.ofConfined()) {
      final MemorySegment scalars = staging.allocate((long) entries.size() * Blst.SCALAR_SIZE, 8);
      try {
        final Opened opened = openAll(entries, scalars);
        final int added = keys.addAll(opened.keys());
        // another connection may have added some of these keys meanwhile
        return new KeyLoadCounts(
            added, opened.duplicates() + (opened.keys().size() - added), opened.rejected());
      } finally {
        scalars.fill((byte) 0);
        wipe();
      }
    }
  }

  /** What opening the entries gave: the keys, in views of the staging segment, and the counts. */
  private record Opened(List<OpenedKey> keys, int duplicates, int rejected) {}

  /**
   * Opens every entry, each scalar into the next free slot of {@code scalars}. The scalar of a
   * duplicate is zeroed at once and its slot reused.
   */
  private Opened openAll(final List<SealedKey> entries, final MemorySegment scalars) {
    final Set<ByteBuffer> seen = new HashSet<>();
    final List<OpenedKey> opened = new ArrayList<>();
    int duplicates = 0;
    int rejected = 0;
    for (final SealedKey entry : entries) {
      final ByteBuffer publicKey = ByteBuffer.wrap(entry.pubKey());
      final MemorySegment scalar =
          scalars.asSlice((long) opened.size() * Blst.SCALAR_SIZE, Blst.SCALAR_SIZE);
      if (!open(entry, scalar)) {
        rejected++;
      } else if (keys.contains(entry.pubKey()) || seen.contains(publicKey)) {
        scalar.fill((byte) 0);
        duplicates++;
      } else {
        seen.add(publicKey);
        opened.add(new OpenedKey(entry.pubKey(), scalar, entry.settings()));
      }
    }
    return new Opened(opened, duplicates, rejected);
  }

  /**
   * Replaces the data key in the cipher by a zero key. The JDK's AES code keeps the last key and
   * its expanded schedule, and overwrites both with zeros when it is initialised with another key.
   * The cipher gets the nonce it had: it decrypts only and is not used again. A cipher that never
   * held the key (there was no entry) has nothing to clear.
   */
  private void wipe() {
    if (lastNonce == null) {
      return;
    }
    try {
      gcm.init(
          Cipher.DECRYPT_MODE,
          new SecretKeySpec(new byte[DEK_SIZE], "AES"),
          new GCMParameterSpec(128, lastNonce));
    } catch (final GeneralSecurityException | RuntimeException e) {
      Log.warn("could not clear the cipher state");
    }
  }

  /**
   * Opens {@code key} into {@code scalar}.
   *
   * @return false when the entry is rejected; {@code scalar} is zeroed then
   */
  private boolean open(final SealedKey key, final MemorySegment scalar) {
    boolean opened = false;
    try {
      lastNonce = key.nonce();
      gcm.init(Cipher.DECRYPT_MODE, dek, new GCMParameterSpec(128, lastNonce));
      // the settings travel in the clear, so an edit to them must fail the tag
      gcm.updateAAD(key.settings().additionalData(key.pubKey()));
      // 32 bytes of ciphertext and the tag give exactly 32 bytes, or an exception
      gcm.doFinal(key.ciphertext(), 0, SEALED_CIPHERTEXT_SIZE, secret, 0);
      blst.scalarFromBigEndian(secret, scalar);
      if (blst.isValidSecretKey(scalar)) {
        opened = Arrays.equals(blst.publicKey(scalar), key.pubKey());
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
