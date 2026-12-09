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
  private static final int CHUNK_SIZE = 32;

  private SszHash() {}

  /** The root of the chunks, each 32 bytes, padded to a power of two with zero chunks. */
  static byte[] merkleize(final byte[]... chunks) {
    final MessageDigest sha256 = sha256();
    byte[][] layer = padToPowerOfTwo(chunks);
    while (layer.length > 1) {
      layer = hashPairs(sha256, layer);
    }
    return layer[0];
  }

  private static byte[][] padToPowerOfTwo(final byte[][] chunks) {
    int width = 1;
    while (width < chunks.length) {
      width *= 2;
    }
    final byte[][] padded = Arrays.copyOf(chunks, width);
    Arrays.fill(padded, chunks.length, width, new byte[CHUNK_SIZE]);
    return padded;
  }

  /** The layer above: the hash of each pair. */
  private static byte[][] hashPairs(final MessageDigest sha256, final byte[][] layer) {
    final byte[][] parents = new byte[layer.length / 2][];
    for (int i = 0; i < parents.length; i++) {
      final byte[] left = layer[2 * i];
      final byte[] right = layer[2 * i + 1];
      sha256.update(left);
      sha256.update(right);
      parents[i] = sha256.digest(); // also resets it for the next pair
    }
    return parents;
  }

  private static MessageDigest sha256() {
    try {
      return MessageDigest.getInstance("SHA-256");
    } catch (final NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is always available", e);
    }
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
}
