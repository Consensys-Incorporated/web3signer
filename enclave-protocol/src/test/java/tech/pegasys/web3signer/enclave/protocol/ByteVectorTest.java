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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class ByteVectorTest {

  @Test
  void copiesInAndOut() {
    final byte[] source = {1, 2, 3};
    final ByteVector vector = ByteVector.of(source);
    source[0] = 9;
    vector.toArray()[1] = 9;

    assertThat(vector.toArray()).containsExactly(1, 2, 3);
    assertThat(vector.size()).isEqualTo(3);
  }

  @Test
  void comparesByContent() {
    assertThat(ByteVector.of(new byte[] {1, 2}))
        .isEqualTo(ByteVector.of(new byte[] {1, 2}))
        .hasSameHashCodeAs(ByteVector.of(new byte[] {1, 2}))
        .isNotEqualTo(ByteVector.of(new byte[] {1, 3}));
  }

  @Test
  void showsHex() {
    assertThat(ByteVector.of(new byte[] {0x0a, (byte) 0xff})).hasToString("0x0aff");
  }

  @Test
  void requiredSizeNamesTheField() {
    assertThat(ByteVector.of(new byte[32], 32, "parentRoot").size()).isEqualTo(32);
    assertThatThrownBy(() -> ByteVector.of(new byte[31], 32, "parentRoot"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("parentRoot is 31 bytes, expected 32");
    assertThatThrownBy(() -> ByteVector.check(ByteVector.zeros(4), 32, "root"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("root is 4 bytes, expected 32");
  }

  @Test
  void detectsZero() {
    assertThat(ByteVector.zeros(20).isZero()).isTrue();
    assertThat(ByteVector.of(new byte[] {0, 1}).isZero()).isFalse();
  }
}
