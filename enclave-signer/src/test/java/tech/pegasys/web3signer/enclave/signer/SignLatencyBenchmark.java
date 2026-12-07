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

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.enclave.client.EnclaveClient;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.SignRequests.SignRequest;
import tech.pegasys.web3signer.enclave.protocol.SignType;
import tech.pegasys.web3signer.enclave.protocol.TestSignRequests;
import tech.pegasys.web3signer.enclave.signer.keys.Blst;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Prints the signing latency of each opcode through a client and an in-process signer, with blst
 * alone as the baseline. Run with {@code -Denclave.bench=true}.
 */
@EnabledIfSystemProperty(named = "enclave.bench", matches = "true")
class SignLatencyBenchmark {
  private static final int WARM_UP = 2_000;
  private static final int REQUESTS = 20_000;

  @Test
  void printLatencies() throws Exception {
    final BLSKeyPair key = TestKeys.random(1).get(0);
    final byte[] pubKey = key.getPublicKey().toBytesCompressed().toArrayUnsafe();
    final byte[] feeRecipient = new byte[20];
    feeRecipient[0] = 1;
    final KeySettings settings =
        KeySettings.of(new byte[32], new byte[4], true, true, feeRecipient);

    try (InProcessEnclaveSigner signer = new InProcessEnclaveSigner();
        EnclaveClient client =
            EnclaveClient.create(
                signer.address(), new EnclaveClient.Options(1, Duration.ofSeconds(5)));
        Arena arena = Arena.ofConfined()) {
      TestKeys.load(signer.context().keys(), signer.context().blst(), List.of(key), settings);
      signer.context().initialized().set(true);

      final Map<String, Supplier<SignRequest>> cases = new LinkedHashMap<>();
      cases.put("SIGN_BLOCK", () -> TestSignRequests.block(pubKey, settings));
      cases.put("SIGN_ATTESTATION", () -> TestSignRequests.attestation(pubKey, settings));
      cases.put(
          "SIGN_VALIDATOR_REGISTRATION",
          () -> TestSignRequests.registration(pubKey, feeRecipient, settings));
      cases.put(
          "SIGN_PROPOSER_PREFERENCES",
          () -> TestSignRequests.preferences(pubKey, feeRecipient, settings));
      for (final SignType type : SignType.values()) {
        cases.put("SIGN " + type, () -> TestSignRequests.objectRoot(pubKey, type, settings));
      }

      final Blst blst = signer.context().blst();
      final MemorySegment scalar = arena.allocate(Blst.SCALAR_SIZE, 8);
      blst.scalarFromBigEndian(key.getSecretKey().toBytes().toArrayUnsafe(), scalar);
      final byte[] root = new byte[32];
      print("blst.sign only", measure(() -> blst.sign(scalar, root)));

      for (final var entry : cases.entrySet()) {
        // requests are built up front so that building them is not timed
        final SignRequest[] requests = new SignRequest[WARM_UP + REQUESTS];
        Arrays.setAll(requests, i -> entry.getValue().get());
        final int[] next = {0};
        print(entry.getKey(), measure(() -> client.sign(requests[next[0]++])));
      }
    }
  }

  private long[] measure(final Runnable call) {
    // the call counts itself: warm-up first, then the timed requests
    for (int i = 0; i < WARM_UP; i++) {
      call.run();
    }
    final long[] nanos = new long[REQUESTS];
    for (int i = 0; i < REQUESTS; i++) {
      final long start = System.nanoTime();
      call.run();
      nanos[i] = System.nanoTime() - start;
    }
    return nanos;
  }

  private void print(final String name, final long[] nanos) {
    final long[] sorted = nanos.clone();
    Arrays.sort(sorted);
    final double mean = Arrays.stream(nanos).average().orElseThrow() / 1_000.0;
    final double p99 = sorted[(int) (sorted.length * 0.99) - 1] / 1_000.0;
    System.out.printf("BENCH %-40s mean %8.1f us  p99 %8.1f us%n", name, mean, p99);
  }
}
