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

import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/** An immutable copy of a byte array, compared by content, so records of it need no boilerplate. */
public final class ByteVector {
  private final byte[] bytes;

  private ByteVector(final byte[] bytes) {
    this.bytes = bytes;
  }

  /** A copy of {@code bytes}. */
  public static ByteVector of(final byte[] bytes) {
    return new ByteVector(Objects.requireNonNull(bytes, "bytes").clone());
  }

  /**
   * A copy of {@code bytes}, which must be {@code size} long.
   *
   * @param name the field, for the exception message
   */
  public static ByteVector of(final byte[] bytes, final int size, final String name) {
    Objects.requireNonNull(bytes, name);
    return check(new ByteVector(bytes.clone()), size, name);
  }

  public static ByteVector zeros(final int size) {
    return new ByteVector(new byte[size]);
  }

  /** Returns {@code value} when it is {@code size} long, for the checks of record constructors. */
  public static ByteVector check(final ByteVector value, final int size, final String name) {
    Objects.requireNonNull(value, name);
    if (value.size() != size) {
      throw new IllegalArgumentException(name + " is " + value.size() + " bytes, expected " + size);
    }
    return value;
  }

  public int size() {
    return bytes.length;
  }

  public boolean isZero() {
    for (final byte b : bytes) {
      if (b != 0) {
        return false;
      }
    }
    return true;
  }

  /** A copy. */
  public byte[] toArray() {
    return bytes.clone();
  }

  @Override
  public boolean equals(final Object other) {
    return other instanceof ByteVector that && Arrays.equals(bytes, that.bytes);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(bytes);
  }

  /** {@code 0x} and the hex digits. */
  @Override
  public String toString() {
    return "0x" + HexFormat.of().formatHex(bytes);
  }
}
