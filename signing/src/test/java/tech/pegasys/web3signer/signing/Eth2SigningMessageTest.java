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
package tech.pegasys.web3signer.signing;

import static org.assertj.core.api.Assertions.assertThat;

import tech.pegasys.teku.infrastructure.bytes.Bytes4;

import java.util.concurrent.atomic.AtomicInteger;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.Test;

class Eth2SigningMessageTest {

  @Test
  void buildsTheDataOnceHoweverOftenItIsRead() {
    final AtomicInteger builds = new AtomicInteger();
    final Eth2SigningData data =
        new Eth2SigningData(
            Bytes4.fromHexString("0x01020304"),
            Bytes32.ZERO,
            new Eth2SigningData.ObjectRoot(Bytes4.fromHexString("0x02000000"), Bytes32.ZERO));
    final Eth2SigningMessage message =
        new Eth2SigningMessage(
            Bytes.random(32),
            () -> {
              builds.incrementAndGet();
              return data;
            });

    assertThat(message.data()).isSameAs(data);
    assertThat(message.data()).isSameAs(data);
    assertThat(builds).hasValue(1);
  }
}
