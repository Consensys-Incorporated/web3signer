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

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/** Hash tree roots, the part of SSZ merkleization that the typed signing containers need. */
final class SszHash {
  static final int CHUNK_SIZE = 32;

  private SszHash() {}

  static byte[] sha256(final byte[] left, final byte[] right) {
    try {
      final MessageDigest digest = MessageDigest.getInstance("SHA-256");
      digest.update(left);
      return digest.digest(right);
    } catch (final NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is always available", e);
    }
  }

  /** The root of the chunks, padded to a power of two with zero chunks. */
  static byte[] merkleize(final byte[]... chunks) {
    int width = 1;
    while (width < chunks.length) {
      width <<= 1;
    }
    byte[][] layer = new byte[width][];
    for (int i = 0; i < width; i++) {
      layer[i] = i < chunks.length ? chunks[i] : new byte[CHUNK_SIZE];
    }
    while (layer.length > 1) {
      final byte[][] next = new byte[layer.length / 2][];
      for (int i = 0; i < next.length; i++) {
        next[i] = sha256(layer[2 * i], layer[2 * i + 1]);
      }
      layer = next;
    }
    return layer[0];
  }

  /** A uint64 is one chunk: little-endian, then zeros. */
  static byte[] uint64Chunk(final long value) {
    return ByteBuffer.allocate(CHUNK_SIZE).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array();
  }

  /** Up to 32 bytes as one chunk, with zeros on the right. */
  static byte[] bytesChunk(final byte[] value) {
    if (value.length > CHUNK_SIZE) {
      throw new IllegalArgumentException("More than " + CHUNK_SIZE + " bytes: " + value.length);
    }
    return Arrays.copyOf(value, CHUNK_SIZE);
  }

  /** A 48 byte vector is two chunks. */
  static byte[] bytes48Root(final byte[] value) {
    if (value.length != 48) {
      throw new IllegalArgumentException("Expected 48 bytes: " + value.length);
    }
    return merkleize(
        Arrays.copyOfRange(value, 0, CHUNK_SIZE), bytesChunk(Arrays.copyOfRange(value, 32, 48)));
  }
}
