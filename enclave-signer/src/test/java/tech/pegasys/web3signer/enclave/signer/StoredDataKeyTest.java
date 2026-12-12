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

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class StoredDataKeyTest {
  private final StoredDataKey stored = new StoredDataKey();

  @Test
  void aNewKeyZeroesTheOneItReplaces() {
    final byte[] first = TestEnvelopes.randomBytes(32);
    final byte[] second = TestEnvelopes.randomBytes(32);
    final byte[] expected = second.clone();
    stored.store(first);
    stored.store(second);
    assertThat(first).containsOnly(0);
    assertThat(stored.copy().key()).isEqualTo(expected);
  }

  @Test
  void theLastLoadOfAnEarlierKeyDoesNotDeleteTheKeyThatReplacedIt() {
    stored.store(TestEnvelopes.randomBytes(32));
    final StoredDataKey.Copy earlier = stored.copy();
    final byte[] later = TestEnvelopes.randomBytes(32);
    final byte[] expected = later.clone();
    stored.store(later);
    stored.delete(earlier.generation());
    assertThat(stored.copy().key()).isEqualTo(expected);

    stored.delete(stored.copy().generation());
    assertThat(later).containsOnly(0);
    assertThat(stored.isStored()).isFalse();
    assertThat(stored.copy()).isNull();
  }
}
