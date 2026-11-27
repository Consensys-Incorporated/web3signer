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

import static tech.pegasys.web3signer.enclave.protocol.Protocol.MAX_KEYS;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.PUBLIC_KEY_SIZE;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Append-only key set shared by all connections.
 *
 * <ul>
 *   <li>Secret scalars live in native memory from {@link Arena#global()}, allocated in chunks. They
 *       are never moved or freed.
 *   <li>A {@link ConcurrentHashMap} from public key to scalar answers lookups without a lock.
 *   <li>The public keys in load order are in an array that is filled before {@code count} is
 *       published, so a page takes no lock either: entries below {@code count} never change.
 *   <li>Writers are synchronized.
 * </ul>
 */
public final class KeyTable {
  /** Returned by {@link #addAll} when the new keys would take the table past {@code MAX_KEYS}. */
  public static final int LIMIT_REACHED = -1;

  private static final int CHUNK_KEYS = 1024;

  private final ConcurrentHashMap<ByteBuffer, MemorySegment> secrets = new ConcurrentHashMap<>();
  private final byte[][] order = new byte[MAX_KEYS][];
  private volatile int count;

  private MemorySegment chunk = MemorySegment.NULL;
  private int chunkUsed = CHUNK_KEYS;

  public int size() {
    return count;
  }

  /** The secret scalar for the public key at {@code buffer[offset..offset + 48)}, or null. */
  public MemorySegment lookup(final byte[] buffer, final int offset) {
    return secrets.get(ByteBuffer.wrap(buffer, offset, PUBLIC_KEY_SIZE));
  }

  public boolean contains(final byte[] publicKey) {
    return secrets.containsKey(ByteBuffer.wrap(publicKey));
  }

  /**
   * Copies {@code count} public keys from {@code publicKeys} (48 bytes each) and their scalars from
   * {@code scalars} (32 bytes each) into the table. Keys already present, and keys repeated inside
   * {@code publicKeys}, are skipped and do not count towards {@code MAX_KEYS}; if the others would
   * take the table past it, nothing is added.
   *
   * @return the number of keys added, or {@link #LIMIT_REACHED}
   */
  public synchronized int addAll(
      final byte[] publicKeys, final MemorySegment scalars, final int count) {
    // before any secret is copied: arguments that are too small must not fail partway
    Objects.checkFromIndexSize(0L, (long) count * PUBLIC_KEY_SIZE, publicKeys.length);
    Objects.checkFromIndexSize(0L, (long) count * Blst.SCALAR_SIZE, scalars.byteSize());

    final int[] fresh = new int[count];
    int added = 0;
    final Set<ByteBuffer> seen = new HashSet<>();
    for (int i = 0; i < count; i++) {
      final ByteBuffer key = ByteBuffer.wrap(publicKeys, i * PUBLIC_KEY_SIZE, PUBLIC_KEY_SIZE);
      if (!secrets.containsKey(key) && seen.add(key)) {
        fresh[added++] = i;
      }
    }
    final int before = this.count;
    if (before + added > MAX_KEYS) {
      return LIMIT_REACHED;
    }

    final byte[][] newKeys = new byte[added][];
    final MemorySegment[] newSecrets = new MemorySegment[added];
    int published = 0;
    try {
      for (int j = 0; j < added; j++) {
        final int i = fresh[j];
        newKeys[j] = Arrays.copyOfRange(publicKeys, i * PUBLIC_KEY_SIZE, (i + 1) * PUBLIC_KEY_SIZE);
        newSecrets[j] = allocateSecret();
        MemorySegment.copy(
            scalars, i * (long) Blst.SCALAR_SIZE, newSecrets[j], 0, Blst.SCALAR_SIZE);
      }
      for (; published < added; published++) {
        order[before + published] = newKeys[published];
        secrets.put(ByteBuffer.wrap(newKeys[published]), newSecrets[published]);
      }
    } catch (final Throwable t) {
      // none of it was published: take back what was put and zero the secrets copied so far
      for (int j = 0; j < published; j++) {
        secrets.remove(ByteBuffer.wrap(newKeys[j]));
      }
      for (final MemorySegment secret : newSecrets) {
        if (secret != null) {
          secret.fill((byte) 0);
        }
      }
      throw t;
    }
    this.count = before + added; // after the keys: a reader below count sees complete entries
    return added;
  }

  private MemorySegment allocateSecret() {
    if (chunkUsed == CHUNK_KEYS) {
      chunk = Arena.global().allocate((long) CHUNK_KEYS * Blst.SCALAR_SIZE, 8);
      chunkUsed = 0;
    }
    return chunk.asSlice((long) chunkUsed++ * Blst.SCALAR_SIZE, Blst.SCALAR_SIZE);
  }

  /** Up to {@code limit} public keys starting at {@code offset}, in load order. */
  public List<byte[]> page(final long offset, final int limit) {
    final int total = count;
    if (offset >= total) {
      return List.of();
    }
    final int from = (int) offset;
    final int to = from + Math.min(limit, total - from);
    final List<byte[]> keys = new ArrayList<>(to - from);
    for (int i = from; i < to; i++) {
      keys.add(order[i].clone());
    }
    return keys;
  }
}
