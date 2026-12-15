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

import java.util.Arrays;

/**
 * The one data key of the signer that {@code LOAD_KEYS} opens entries with, shared by every
 * connection.
 *
 * <p>Only a {@code LOAD_TRUST} that verified the trust certificate under a data key stores it, so
 * the stored key is always one that the installed trust certificate was checked under. A new one
 * replaces the old one, which is zeroed. Only the last {@code LOAD_KEYS} of a provisioning deletes
 * it; otherwise it stays until the next successful {@code LOAD_TRUST} or until the signer restarts.
 *
 * <p>Each load works on a {@link #copy() copy}, so that a key replaced during a load is not zeroed
 * under it.
 */
public final class StoredDataKey {
  /** A copy of the stored key, and which stored key it is a copy of. */
  @SuppressWarnings("ArrayRecordComponent")
  record Copy(byte[] key, long generation) {}

  private byte[] key;

  /** Counts the keys stored so far, so that a delete can tell whether the key is still the same. */
  private long generation;

  /** Stores {@code newKey}, which this object now owns, and zeroes the key it replaces. */
  synchronized void store(final byte[] newKey) {
    zero();
    key = newKey;
    generation++;
  }

  /** A copy of the stored key, which the caller zeroes after use, or null when none is stored. */
  synchronized Copy copy() {
    return key == null ? null : new Copy(key.clone(), generation);
  }

  /**
   * Zeroes and deletes the stored key if it is still the one of {@code generation}: a key that a
   * later {@code LOAD_TRUST} stored belongs to another provisioning.
   */
  synchronized void delete(final long generation) {
    if (this.generation == generation) {
      zero();
    }
  }

  synchronized boolean isStored() {
    return key != null;
  }

  private void zero() {
    if (key != null) {
      Arrays.fill(key, (byte) 0);
      key = null;
    }
  }
}
