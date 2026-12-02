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

import static java.lang.foreign.ValueLayout.JAVA_INT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.MAX_KEYS;

import tech.pegasys.web3signer.enclave.signer.keys.KeyTable.OpenedKey;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

class KeyTableTest {
  /**
   * A public key whose bytes derive from {@code id} (SplitMix64 of id and position); the scalar
   * holds {@code id}.
   */
  private static byte[] publicKey(final int id) {
    final byte[] key = new byte[48];
    for (int i = 0; i < key.length; i += 8) {
      long z = (((long) id << 8) | i) + 0x9E3779B97F4A7C15L;
      z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
      z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
      z ^= z >>> 31;
      for (int b = 0; b < 8; b++) {
        key[i + b] = (byte) (z >>> (8 * b));
      }
    }
    key[0] = (byte) 0x80; // compression flag, as in real keys
    return key;
  }

  private static int add(final KeyTable table, final int from, final int count)
      throws KeyTable.LimitReachedException {
    return add(table, ids(from, count));
  }

  private static int[] ids(final int from, final int count) {
    final int[] ids = new int[count];
    for (int i = 0; i < count; i++) {
      ids[i] = from + i;
    }
    return ids;
  }

  private static int add(final KeyTable table, final int[] ids)
      throws KeyTable.LimitReachedException {
    try (Arena arena = Arena.ofConfined()) {
      final List<OpenedKey> opened = new ArrayList<>(ids.length);
      for (final int id : ids) {
        final MemorySegment scalar = arena.allocate(32, 8);
        scalar.set(JAVA_INT, 0, id);
        opened.add(new OpenedKey(publicKey(id), scalar));
      }
      return table.addAll(opened);
    }
  }

  private static int scalarId(final MemorySegment scalar) {
    return scalar.get(JAVA_INT, 0);
  }

  @Test
  void lookupHitAndMiss() throws Exception {
    final KeyTable table = new KeyTable();
    assertThat(table.lookup(publicKey(1))).isNull();
    assertThat(add(table, 0, 100)).isEqualTo(100);
    for (int i = 0; i < 100; i++) {
      assertThat(scalarId(table.lookup(publicKey(i)))).isEqualTo(i);
    }
    assertThat(table.lookup(publicKey(100))).isNull();
    final byte[] almost = publicKey(5);
    almost[47] ^= 1;
    assertThat(table.lookup(almost)).isNull();
  }

  @Test
  void duplicatesAreSkipped() throws Exception {
    final KeyTable table = new KeyTable();
    assertThat(add(table, 0, 10)).isEqualTo(10);
    assertThat(add(table, 5, 10)).isEqualTo(5);
    assertThat(table.size()).isEqualTo(15);
  }

  @Test
  void keysPastTheLimitAreRefusedAndNoneOfThemIsAdded() throws Exception {
    final KeyTable table = new KeyTable();
    final int held = MAX_KEYS - 10;
    for (int from = 0; from < held; from += 4096) {
      add(table, from, Math.min(4096, held - from));
    }
    assertThat(table.size()).isEqualTo(held);
    // 11 new keys do not fit: not even the first ten are added
    assertThatThrownBy(() -> add(table, held, 11))
        .isInstanceOf(KeyTable.LimitReachedException.class);
    assertThat(table.size()).isEqualTo(held);
    assertThat(table.contains(publicKey(held))).isFalse();
    // keys that are already present do not count: 5 present and 10 new fit exactly
    assertThat(add(table, held - 5, 15)).isEqualTo(10);
    assertThat(table.size()).isEqualTo(MAX_KEYS);
    // at the limit, present keys are still duplicates and a new one is refused
    assertThat(add(table, 0, 5)).isEqualTo(0);
    assertThatThrownBy(() -> add(table, MAX_KEYS, 1))
        .isInstanceOf(KeyTable.LimitReachedException.class);
    assertThat(table.size()).isEqualTo(MAX_KEYS);
  }

  @Test
  void aKeyOfTheWrongSizeIsRefusedAndNothingOfTheBatchIsAdded() throws Exception {
    final KeyTable table = new KeyTable();
    try (Arena arena = Arena.ofConfined()) {
      final MemorySegment scalar = arena.allocate(32, 8);
      final OpenedKey good = new OpenedKey(publicKey(1), scalar);
      assertThatThrownBy(() -> table.addAll(List.of(good, new OpenedKey(new byte[47], scalar))))
          .isInstanceOf(IllegalArgumentException.class);
      assertThatThrownBy(
              () -> table.addAll(List.of(good, new OpenedKey(publicKey(2), arena.allocate(31, 1)))))
          .isInstanceOf(IllegalArgumentException.class);
    }
    assertThat(table.size()).isZero();
    assertThat(table.contains(publicKey(1))).isFalse();
  }

  /**
   * A map that fails on its {@code failingPut}th put (never, for 0) after it has stored that entry.
   * It keeps the segments that the rollback offers to {@code remove}, in the order of the batch:
   * they are the copies of the table, which a test cannot reach otherwise.
   */
  @SuppressWarnings("serial")
  private static final class FailingMap extends ConcurrentHashMap<ByteBuffer, MemorySegment> {
    private final int failingPut;
    private final List<MemorySegment> offered = new ArrayList<>();
    private int puts;

    FailingMap(final int failingPut) {
      this.failingPut = failingPut;
    }

    @Override
    public MemorySegment put(final ByteBuffer key, final MemorySegment value) {
      final MemorySegment previous = super.put(key, value);
      if (++puts == failingPut) {
        throw new IllegalStateException("failed after storing the entry");
      }
      return previous;
    }

    @Override
    public boolean remove(final Object key, final Object value) {
      offered.add((MemorySegment) value);
      return super.remove(key, value);
    }
  }

  private static boolean isZero(final MemorySegment secret) {
    return secret.mismatch(MemorySegment.ofArray(new byte[(int) secret.byteSize()])) == -1;
  }

  @Test
  void aFailureWhileCopyingTakesTheBatchBackAndZeroesTheCopy() throws Exception {
    final FailingMap secrets = new FailingMap(0);
    final KeyTable table = new KeyTable(secrets);
    final Arena closed = Arena.ofConfined();
    final MemorySegment gone = closed.allocate(32, 8);
    closed.close();
    try (Arena arena = Arena.ofConfined()) {
      final OpenedKey first = new OpenedKey(publicKey(1), arena.allocate(32, 8).fill((byte) 0x55));
      // the copy of the second scalar fails after the first one was copied
      assertThatThrownBy(() -> table.addAll(List.of(first, new OpenedKey(publicKey(2), gone))))
          .isInstanceOf(IllegalStateException.class);
    }
    assertThat(table.size()).isZero();
    assertThat(table.contains(publicKey(1))).isFalse();
    assertThat(table.page(0, 10)).isEmpty();
    // the copy was never visible, so nothing can be using it
    assertThat(secrets.offered).hasSize(1);
    assertThat(isZero(secrets.offered.get(0))).isTrue();
    // the table is intact
    assertThat(add(table, 1, 2)).isEqualTo(2);
    assertThat(scalarId(table.lookup(publicKey(2)))).isEqualTo(2);
  }

  @Test
  void aFailureWhilePublishingTakesTheBatchBackAndZeroesOnlyTheSecretsThatWereNeverVisible()
      throws Exception {
    final FailingMap secrets = new FailingMap(2);
    final KeyTable table = new KeyTable(secrets);

    assertThatThrownBy(() -> add(table, 1, 3)).isInstanceOf(IllegalStateException.class);

    assertThat(secrets).isEmpty();
    assertThat(table.size()).isZero();
    for (int id = 1; id <= 3; id++) {
      assertThat(table.lookup(publicKey(id))).isNull();
    }
    assertThat(table.page(0, 10)).isEmpty();
    // The first two were visible, the second one through the put that threw, and a SIGN may be
    // using them: they keep their scalars. The third never was visible and is zeroed.
    assertThat(secrets.offered).hasSize(3);
    assertThat(isZero(secrets.offered.get(0))).isFalse();
    assertThat(isZero(secrets.offered.get(1))).isFalse();
    assertThat(isZero(secrets.offered.get(2))).isTrue();
    // the table is intact
    assertThat(add(table, 1, 3)).isEqualTo(3);
    assertThat(table.page(0, 10)).hasSize(3);
  }

  @Test
  void pagesAcrossSeveralAddsInLoadOrder() throws Exception {
    final KeyTable table = new KeyTable();
    add(table, 0, 7);
    add(table, 7, 1);
    add(table, 8, 12);
    final List<byte[]> seen = new ArrayList<>();
    for (int offset = 0; ; ) {
      final List<byte[]> page = table.page(offset, 3);
      if (page.isEmpty()) {
        break;
      }
      seen.addAll(page);
      offset += page.size();
    }
    assertThat(seen).hasSize(20);
    for (int i = 0; i < 20; i++) {
      assertThat(seen.get(i)).isEqualTo(publicKey(i));
    }
    assertThat(table.page(25, 3)).isEmpty();
    assertThat(table.page(0xFFFF_FFFFL, 3)).isEmpty();
  }

  @Test
  void aPageIsCutAtTheEndAndEmptyWithoutRoom() throws Exception {
    final KeyTable table = new KeyTable();
    add(table, 0, 20);

    assertThat(table.page(18, 100)).hasSize(2);
    assertThat(table.page(20, 5)).isEmpty();
    assertThat(table.page(3, 0)).isEmpty();
    assertThat(table.page(3, -1)).isEmpty();
  }

  @Test
  void aPageHoldsCopiesOfTheKeys() throws Exception {
    final KeyTable table = new KeyTable();
    add(table, 0, 1);

    table.page(0, 1).get(0)[5] ^= 1;

    assertThat(table.page(0, 1).get(0)).isEqualTo(publicKey(0));
  }

  @Test
  void pagesAndLookupsFromEightThreadsDuringAdds() throws Exception {
    final KeyTable table = new KeyTable();
    final AtomicBoolean done = new AtomicBoolean();
    final AtomicLong pages = new AtomicLong();
    try (ExecutorService readers = Executors.newFixedThreadPool(8)) {
      final List<Future<?>> results = new ArrayList<>();
      for (int t = 0; t < 8; t++) {
        results.add(
            readers.submit(
                () -> {
                  while (!done.get()) {
                    final int size = table.size();
                    final List<byte[]> page = table.page(0, size);
                    // count only grows, so a page up to an observed size is always full
                    assertThat(page).hasSize(size);
                    for (int i = 0; i < size; i++) {
                      assertThat(page.get(i)).isEqualTo(publicKey(i));
                      final MemorySegment scalar = table.lookup(page.get(i));
                      assertThat(scalar).isNotNull();
                      assertThat(scalarId(scalar)).isEqualTo(i);
                    }
                    pages.incrementAndGet();
                  }
                  return null;
                }));
      }
      try {
        for (int batch = 0; batch < 40; batch++) {
          assertThat(add(table, batch * 250, 250)).isEqualTo(250);
          // let the readers page this size before the next add; stop waiting if one failed
          final long target = pages.get() + 8;
          while (pages.get() < target && results.stream().noneMatch(Future::isDone)) {
            Thread.onSpinWait();
          }
        }
      } finally {
        done.set(true);
      }
      for (final Future<?> result : results) {
        result.get(30, TimeUnit.SECONDS);
      }
    }
    assertThat(table.size()).isEqualTo(10_000);
    assertThat(pages.get()).isGreaterThanOrEqualTo(40L * 8);
  }
}
