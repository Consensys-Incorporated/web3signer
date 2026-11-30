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

import java.io.IOException;
import java.net.ConnectException;

import org.junit.jupiter.api.Test;

class SignerUnavailableExceptionTest {

  @Test
  void keepsTheMessageOfAnExceptionWithoutACause() {
    assertThat(SignerUnavailableException.messageWithRootCause(new IllegalStateException("closed")))
        .isEqualTo("closed");
  }

  @Test
  void addsTheRootCauseMessage() {
    final Exception e =
        new IllegalStateException(
            "unavailable", new IOException("wrapped", new ConnectException("Connection refused")));

    assertThat(SignerUnavailableException.messageWithRootCause(e))
        .isEqualTo("unavailable: Connection refused");
  }

  @Test
  void leavesOutARootCauseWithoutAMessage() {
    final Exception e =
        new IllegalStateException(
            "unavailable", new IOException("Connection reset", new IOException((String) null)));

    assertThat(SignerUnavailableException.messageWithRootCause(e)).isEqualTo("unavailable");
  }

  @Test
  void usesTheClassNameWhenThereIsNoMessage() {
    assertThat(SignerUnavailableException.messageWithRootCause(new NullPointerException()))
        .isEqualTo("NullPointerException");
  }

  @Test
  void prefixesTheMessage() {
    assertThat(new SignerUnavailableException(new IllegalStateException("closed")))
        .hasMessage("Signer unavailable: closed")
        .hasCauseInstanceOf(IllegalStateException.class);
  }
}
