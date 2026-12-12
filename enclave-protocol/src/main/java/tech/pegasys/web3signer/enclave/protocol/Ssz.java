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

import static java.nio.ByteOrder.LITTLE_ENDIAN;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * The part of <a href="https://github.com/ethereum/ssz-specs">SSZ</a> that the protocol uses:
 * containers of {@code Uint8}, {@code Uint16}, {@code Uint32}, {@code Uint64}, byte vectors and
 * byte lists, with the byte lists after the fixed fields, and lists of fixed-size containers as a
 * whole body.
 */
final class Ssz {
  static final int BYTES_PER_LENGTH_OFFSET = 4;

  private Ssz() {}

  static Writer writeContainer() {
    return new Writer();
  }

  /** Decodes a whole body as one container; the body must be used up. */
  static <T> T readContainer(final byte[] body, final String what, final Decoder<T> decoder)
      throws IOException {
    final Reader reader = new Reader(body, what);
    final T value = decoder.decode(reader);
    reader.checkNothingLeft();
    return value;
  }

  /** Encodes a whole body as a list of fixed-size containers: their fields one after another. */
  static <T> byte[] writeList(final List<T> items, final int maxCount, final Encoder<T> encoder) {
    checkArgument(
        items.size() <= maxCount,
        "List of " + items.size() + " items, at most " + maxCount + " allowed");
    final Writer out = new Writer();
    for (final T item : items) {
      encoder.encode(out, item);
    }
    checkArgument(out.byteLists.isEmpty(), "List items must be of fixed size");
    return out.toBytes();
  }

  /** Decodes a whole body as a list of fixed-size containers, until the body runs out. */
  static <T> List<T> readList(
      final byte[] body, final int maxCount, final String what, final Decoder<T> decoder)
      throws IOException {
    final Reader reader = new Reader(body, what);
    final List<T> items = new ArrayList<>();
    while (reader.in.hasRemaining()) {
      if (items.size() >= maxCount) {
        throw reader.malformed("list longer than " + maxCount);
      }
      items.add(decoder.decode(reader));
    }
    return items;
  }

  /** Encodes a whole body as a byte list of at most {@code maxSize} bytes. */
  static byte[] writeByteList(final byte[] value, final int maxSize) {
    checkArgument(
        value.length <= maxSize,
        "Byte list of " + value.length + " bytes, at most " + maxSize + " allowed");
    return value;
  }

  /** Decodes a whole body as a byte list of at most {@code maxSize} bytes. */
  static byte[] readByteList(final byte[] body, final int maxSize, final String what)
      throws IOException {
    checkBody(body.length <= maxSize, what, "byte list longer than " + maxSize);
    return body;
  }

  /** Writes the fields of a container or of one list item. */
  @FunctionalInterface
  interface Encoder<T> {
    void encode(Writer out, T value);
  }

  /** Reads the fields of a container or of one list item. */
  @FunctionalInterface
  interface Decoder<T> {
    T decode(Reader in) throws IOException;
  }

  /** Throws {@link IllegalArgumentException}: a value the message cannot carry. */
  private static void checkArgument(final boolean valid, final String message) {
    if (!valid) {
      throw new IllegalArgumentException(message);
    }
  }

  /**
   * Returns {@code value} when it is {@code size} bytes, for the checks of record constructors.
   *
   * @param name the field, for the exception message
   */
  static byte[] checkSize(final byte[] value, final int size, final String name) {
    Objects.requireNonNull(value, name);
    if (value.length != size) {
      throw new IllegalArgumentException(name + " is " + value.length + " bytes, expected " + size);
    }
    return value;
  }

  /** Throws the {@link IOException} of a malformed body. */
  static void checkBody(final boolean valid, final String what, final String reason)
      throws IOException {
    if (!valid) {
      throw new IOException("Malformed " + what + ": " + reason);
    }
  }

  /** Encodes one container. {@link #toBytes()} places the offsets at the end of the fixed part. */
  static final class Writer {
    private final List<byte[]> fixed = new ArrayList<>();
    private int fixedLength;
    private final List<byte[]> byteLists = new ArrayList<>(2);

    private Writer() {}

    Writer uint8(final int value) {
      return uint(value, 1);
    }

    /** An SSZ boolean: one byte, 0 or 1. */
    Writer bool(final boolean value) {
      return uint(value ? 1 : 0, 1);
    }

    Writer uint16(final int value) {
      return uint(value, 2);
    }

    Writer uint32(final long value) {
      return uint(value, 4);
    }

    /** Any {@code long} is a valid value: it is read as unsigned. */
    Writer uint64(final long value) {
      return uint(value, 8);
    }

    /** A byte vector of exactly {@code size} bytes. */
    Writer vector(final byte[] value, final int size) {
      if (value.length != size) {
        throw new IllegalArgumentException(
            "Byte vector of " + value.length + " bytes, expected " + size);
      }
      requireFixed();
      fixed.add(value); // copied once, by toBytes
      fixedLength += size;
      return this;
    }

    Writer byteList(final byte[] value, final int maxSize) {
      if (value.length > maxSize) {
        throw new IllegalArgumentException(
            "Byte list of " + value.length + " bytes, at most " + maxSize + " allowed");
      }
      byteLists.add(value);
      return this;
    }

    private Writer uint(final long value, final int size) {
      // every long is a valid uint64, and 1L << 64 is not 2^64 but 1
      if (size < 8 && (value < 0 || value >= 1L << (8 * size))) {
        throw new IllegalArgumentException("uint" + 8 * size + " out of range: " + value);
      }
      requireFixed();
      final byte[] bytes = new byte[size];
      for (int i = 0; i < size; i++) {
        bytes[i] = (byte) (value >>> (8 * i));
      }
      fixed.add(bytes);
      fixedLength += size;
      return this;
    }

    private void requireFixed() {
      if (!byteLists.isEmpty()) {
        throw new IllegalStateException("Fixed fields must come before byte lists");
      }
    }

    byte[] toBytes() {
      final int fixedSize = fixedLength + BYTES_PER_LENGTH_OFFSET * byteLists.size();
      int size = fixedSize;
      for (final byte[] byteList : byteLists) {
        size += byteList.length;
      }
      final ByteBuffer out = ByteBuffer.allocate(size).order(LITTLE_ENDIAN);
      for (final byte[] part : fixed) {
        out.put(part);
      }
      int offset = fixedSize;
      for (final byte[] byteList : byteLists) {
        out.putInt(offset);
        out.put(offset, byteList);
        offset += byteList.length;
      }
      return out.array();
    }
  }

  /**
   * Decodes one container, or the items of a list, field by field. At the first byte list it reads
   * all the offsets: the first one is the size of the fixed part, so it gives their number.
   */
  static final class Reader {
    private final ByteBuffer in;
    private final String what;

    /** Start of each byte list, then the end of the body; null before the first byte list. */
    private int[] bounds;

    private int nextByteList;

    private Reader(final byte[] body, final String what) {
      this.in = ByteBuffer.wrap(body).order(LITTLE_ENDIAN);
      this.what = what;
    }

    int uint8() throws IOException {
      return fixed(1).get() & 0xff;
    }

    /** An SSZ boolean: any byte but 0 or 1 is malformed. */
    boolean bool() throws IOException {
      final int value = uint8();
      checkBody(value <= 1, "boolean is " + value);
      return value == 1;
    }

    int uint16() throws IOException {
      return fixed(2).getShort() & 0xffff;
    }

    long uint32() throws IOException {
      return Integer.toUnsignedLong(fixed(4).getInt());
    }

    /** Returned as a {@code long}: values from 2^63 are negative. */
    long uint64() throws IOException {
      return fixed(8).getLong();
    }

    byte[] vector(final int size) throws IOException {
      final byte[] value = new byte[size];
      fixed(size).get(value);
      return value;
    }

    byte[] byteList(final int maxSize) throws IOException {
      if (bounds == null) {
        readOffsets();
      }
      final int count = bounds.length - 1;
      if (nextByteList >= count) {
        throw malformed("has " + count + " byte lists, expected at least " + (nextByteList + 1));
      }
      final int from = bounds[nextByteList];
      final int to = bounds[++nextByteList];
      if (to - from > maxSize) {
        throw malformed("byte list longer than " + maxSize);
      }
      final byte[] value = new byte[to - from];
      in.get(from, value);
      return value;
    }

    private ByteBuffer fixed(final int size) throws IOException {
      if (bounds != null) {
        throw new IllegalStateException(what + ": fixed fields must come before byte lists");
      }
      checkBody(in.remaining() >= size, "shorter than its fixed part");
      return in;
    }

    /** The rest of the fixed part is offsets, and the end of the body closes the last byte list. */
    private void readOffsets() throws IOException {
      final int start = in.position();
      checkBody(in.remaining() >= BYTES_PER_LENGTH_OFFSET, "shorter than its fixed part");
      final long fixedSize = Integer.toUnsignedLong(in.getInt());
      checkBody(
          fixedSize >= start + BYTES_PER_LENGTH_OFFSET
              && fixedSize <= in.limit()
              && (fixedSize - start) % BYTES_PER_LENGTH_OFFSET == 0,
          "first offset is not the size of the fixed part");
      final int count = (int) (fixedSize - start) / BYTES_PER_LENGTH_OFFSET;
      bounds = new int[count + 1];
      bounds[0] = (int) fixedSize;
      for (int i = 1; i <= count; i++) {
        // read signed, so an offset of 2^31 or more fails the order check; the end of the body
        // closes the last byte list
        bounds[i] = i < count ? in.getInt() : in.limit();
        checkBody(bounds[i] >= bounds[i - 1], "offsets decrease or point past the end");
      }
    }

    private void checkNothingLeft() throws IOException {
      if (bounds == null) {
        checkBody(!in.hasRemaining(), "trailing bytes");
      } else {
        final int count = bounds.length - 1;
        checkBody(nextByteList == count, "has " + count + " byte lists, expected " + nextByteList);
      }
    }

    void checkBody(final boolean valid, final String reason) throws IOException {
      Ssz.checkBody(valid, what, reason);
    }

    /** The {@link IOException} of a malformed body, for the caller to throw. */
    IOException malformed(final String reason) {
      return new IOException("Malformed " + what + ": " + reason);
    }
  }
}
