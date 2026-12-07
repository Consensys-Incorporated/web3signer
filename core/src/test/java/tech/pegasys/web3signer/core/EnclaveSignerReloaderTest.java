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
package tech.pegasys.web3signer.core;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.FakeEnclaveSigner;
import tech.pegasys.web3signer.signing.SignerUnavailableException;
import tech.pegasys.web3signer.signing.TestEnclaveSignerParameters;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.EnclaveSignerStatus;
import tech.pegasys.web3signer.signing.bulkloading.BlsEnclaveBulkLoader.LoadedSigners;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class EnclaveSignerReloaderTest {
  private final FakeEnclaveSigner enclave = new FakeEnclaveSigner();
  private final BlsEnclaveBulkLoader loader =
      new BlsEnclaveBulkLoader(new TestEnclaveSignerParameters(enclave.address().toString()));
  private final AtomicInteger reloads = new AtomicInteger();
  private final ArtifactSignerProvider provider = mock(ArtifactSignerProvider.class);
  private final EnclaveSignerReloader reloader =
      new EnclaveSignerReloader(loader, List.of(provider));

  EnclaveSignerReloaderTest() {
    when(provider.load())
        .thenAnswer(
            invocation -> {
              reloads.incrementAndGet();
              return CompletableFuture.completedFuture(loader.load().getErrorCount());
            });
  }

  @AfterEach
  void tearDown() {
    loader.close();
    enclave.close();
  }

  @Test
  void currentSignersAreNotReloaded() {
    enclave.load(FakeEnclaveSigner.randomKeys(2));
    loader.load();

    poll(3);

    assertThat(reloads).hasValue(0);
  }

  @Test
  void aRestartedEnclaveIsReloadedOnceItsKeyCountHoldsForTwoPolls() {
    enclave.load(FakeEnclaveSigner.randomKeys(2));
    loader.load();
    enclave.restart(FakeEnclaveSigner.randomKeys(1));

    poll(1);
    assertThat(reloads).hasValue(0);
    enclave.load(FakeEnclaveSigner.randomKeys(1));
    poll(1);
    assertThat(reloads).hasValue(0);
    poll(1);

    assertThat(reloads).hasValue(1);
    assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);
    assertThat(loader.status().keyCount()).isEqualTo(2);
    poll(2);
    assertThat(reloads).hasValue(1);
  }

  @Test
  void addedKeysAreReloadedOnceTheirCountHoldsForTwoPolls() {
    enclave.load(FakeEnclaveSigner.randomKeys(2));
    loader.load();
    enclave.load(FakeEnclaveSigner.randomKeys(1));

    poll(1);
    assertThat(reloads).hasValue(0);
    poll(1);

    assertThat(reloads).hasValue(1);
    assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);
  }

  @Test
  void anEnclaveThatWasNotLoadedIsLoadedOnceItIsProvisioned() {
    loader.load();

    poll(3);
    assertThat(reloads).hasValue(0);
    enclave.load(FakeEnclaveSigner.randomKeys(2));
    poll(2);

    assertThat(reloads).hasValue(1);
    assertThat(loader.status().loadedSigners()).isEqualTo(LoadedSigners.CURRENT);
  }

  @Test
  void anOutageBetweenPollsStartsTheCountAgain() {
    final BlsEnclaveBulkLoader flaky = mock(BlsEnclaveBulkLoader.class);
    final EnclaveSignerStatus added = new EnclaveSignerStatus(3, "boot", LoadedSigners.KEYS_ADDED);
    when(flaky.status())
        .thenReturn(added)
        .thenThrow(new SignerUnavailableException(new IOException("down")))
        .thenReturn(added);
    doReturn(CompletableFuture.completedFuture(0L)).when(provider).load();
    final EnclaveSignerReloader flakyReloader = new EnclaveSignerReloader(flaky, List.of(provider));

    flakyReloader.run();
    flakyReloader.run();
    flakyReloader.run();
    verify(provider, never()).load();

    flakyReloader.run();
    verify(provider).load();
  }

  @Test
  void aFailedReloadIsRetriedAtTheNextPoll() {
    enclave.load(FakeEnclaveSigner.randomKeys(2));
    loader.load();
    enclave.load(FakeEnclaveSigner.randomKeys(1));
    doAnswer(
            invocation -> {
              reloads.incrementAndGet();
              return CompletableFuture.failedFuture(new IllegalStateException("load failed"));
            })
        .when(provider)
        .load();

    poll(3);

    assertThat(reloads).hasValue(2);
  }

  private void poll(final int times) {
    for (int i = 0; i < times; i++) {
      reloader.run();
    }
  }
}
