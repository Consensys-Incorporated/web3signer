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

import tech.pegasys.web3signer.enclave.protocol.KeySettings;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * An append-only table from public key to secret scalar and the settings sealed with it, shared by
 * all connections, that also lists the public keys in load order.
 *
 * <ul>
 *   <li>Secret scalars live in native memory from {@link Arena#global()}, allocated in chunks. They
 *       are never moved or freed.
 *   <li>A {@link ConcurrentHashMap} from public key to {@link LoadedKey} answers lookups without a
 *       lock.
 *   <li>The public keys in load order are in an array that is filled before {@code count} is
 *       published, so a page takes no lock either: entries below {@code count} never change.
 *   <li>Writers are synchronized.
 * </ul>
 */
public final class KeyTable {
  /** The new keys would take the table past {@code MAX_KEYS}; nothing was added. */
  public static final class LimitReachedException extends Exception {
    private static final long serialVersionUID = 1L;

    private LimitReachedException() {
      super("the key table would hold more than MAX_KEYS keys", null, false, false);
    }
  }

  /**
   * A public key, the secret scalar that opened for it and the settings sealed with it. The scalar
   * is a view of memory that the caller owns: the table copies the key and the scalar.
   */
  @SuppressWarnings("ArrayRecordComponent")
  public record OpenedKey(byte[] publicKey, MemorySegment scalar, KeySettings settings) {
    /**
     * @throws IllegalArgumentException if the public key is not 48 bytes or the scalar not 32
     */
    public OpenedKey {
      Objects.requireNonNull(settings, "settings");
      if (publicKey.length != PUBLIC_KEY_SIZE || scalar.byteSize() != Blst.SCALAR_SIZE) {
        throw new IllegalArgumentException("a public key must be 48 bytes and a scalar 32");
      }
    }
  }

  /** A key in the table: its scalar in the table's memory, and what it may sign. */
  public record LoadedKey(MemorySegment scalar, KeySettings settings) {}

  /** A key copied for the table, with the exact value that goes into the map. */
  @SuppressWarnings("ArrayRecordComponent")
  private record Copy(byte[] publicKey, LoadedKey loaded) {}

  private static final int CHUNK_KEYS = 1024;

  private final ConcurrentHashMap<ByteBuffer, LoadedKey> secrets;
  private final byte[][] order = new byte[MAX_KEYS][];
  private volatile int count;

  private MemorySegment chunk = MemorySegment.NULL;
  private int chunkUsed = CHUNK_KEYS;

  public KeyTable() {
    this(new ConcurrentHashMap<>());
  }

  /** For tests that need a map that fails. */
  KeyTable(final ConcurrentHashMap<ByteBuffer, LoadedKey> secrets) {
    this.secrets = secrets;
  }

  public int size() {
    return count;
  }

  /** The scalar and settings for {@code publicKey}, or null. */
  public LoadedKey lookup(final byte[] publicKey) {
    return secrets.get(ByteBuffer.wrap(publicKey));
  }

  public boolean contains(final byte[] publicKey) {
    return secrets.containsKey(ByteBuffer.wrap(publicKey));
  }

  /**
   * Copies the keys into the table. The keys must differ from each other. Keys the table already
   * holds are skipped, keeping their first settings, and do not count towards {@code MAX_KEYS}; if
   * the others would take the table past it, nothing is added. If anything else fails, nothing is
   * added either, and the secrets that were copied are zeroed.
   *
   * @return the number of keys added
   * @throws LimitReachedException if the table would hold more than {@code MAX_KEYS} keys
   */
  public synchronized int addAll(final List<OpenedKey> opened) throws LimitReachedException {
    final List<OpenedKey> fresh =
        opened.stream().filter(key -> !contains(key.publicKey())).toList();
    final int before = count;
    if (before + fresh.size() > MAX_KEYS) {
      throw new LimitReachedException();
    }

    final List<Copy> copies = new ArrayList<>(fresh.size());
    try {
      for (final OpenedKey key : fresh) {
        final MemorySegment secret = allocateSecret();
        secret.copyFrom(key.scalar());
        copies.add(new Copy(key.publicKey().clone(), new LoadedKey(secret, key.settings())));
      }
      int next = before;
      for (final Copy copy : copies) {
        order[next++] = copy.publicKey();
        secrets.put(ByteBuffer.wrap(copy.publicKey()), copy.loaded());
      }
    } catch (final Throwable t) {
      // None of these keys was in the table before and this is the only writer, so a remove that
      // succeeds took out an entry that was made visible, even one whose put threw after inserting
      // it. A visible secret may be in use by a signing request, so only the others are zeroed.
      for (final Copy copy : copies) {
        if (!secrets.remove(ByteBuffer.wrap(copy.publicKey()), copy.loaded())) {
          copy.loaded().scalar().fill((byte) 0);
        }
      }
      throw t;
    }
    count = before + copies.size(); // after the keys: a reader below count sees complete entries
    return copies.size();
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
    final int from = (int) Math.min(offset, total);
    final int to = from + Math.min(Math.max(limit, 0), total - from);
    return Arrays.stream(order, from, to).map(byte[]::clone).toList();
  }
}
