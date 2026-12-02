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
package tech.pegasys.web3signer.enclave.signer.keys;

import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static org.assertj.core.api.Assertions.assertThat;

import tech.pegasys.web3signer.enclave.signer.BlstTestLibrary;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

class BlstTest {
  private static final HexFormat HEX = HexFormat.of();
  private static final Blst BLST = BlstTestLibrary.blst();

  @Test
  void knownAnswer() {
    try (Arena arena = Arena.ofConfined()) {
      final MemorySegment scalar = Blst.allocateScalar(arena);
      BLST.scalarFromBigEndian(
          HEX.parseHex("25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866"), scalar);
      assertThat(BLST.isValidSecretKey(scalar)).isTrue();
      final byte[] publicKey = BLST.publicKey(scalar);
      assertThat(HEX.formatHex(publicKey))
          .isEqualTo(
              "a99a76ed7796f7be22d5b7e85deeb7c5677e88e511e0b337618f8c4eb61349b4bf2d153f649f7b53359fe8b94a38e44c");
    }
  }

  /** The scratch memory is sized by these constants, and blst writes whole structs into it. */
  @Test
  void theStructSizesAreThoseOfTheLibrary() throws Throwable {
    final SymbolLookup lookup = SymbolLookup.libraryLookup(BlstTestLibrary.path(), Arena.global());

    assertThat(sizeof(lookup, "blst_p1_sizeof")).isEqualTo(Blst.P1_SIZE);
    assertThat(sizeof(lookup, "blst_p2_sizeof")).isEqualTo(Blst.P2_SIZE);
  }

  private static long sizeof(final SymbolLookup lookup, final String function) throws Throwable {
    final MethodHandle handle =
        Linker.nativeLinker()
            .downcallHandle(lookup.find(function).orElseThrow(), FunctionDescriptor.of(JAVA_LONG));
    return (long) handle.invokeExact();
  }

  /**
   * Signatures from the Ethereum BLS test vectors (ethereum/bls12-381-tests v0.1.2,
   * sign/sign_case_*): one key and three signing roots. They are fixed values that libblst did not
   * produce.
   */
  @Test
  void signsLikeTheBlsSpecTestVectors() {
    final byte[] secret =
        HEX.parseHex("263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f21c278fe1462040e3");
    final String[][] cases = {
      {
        "00".repeat(32),
        "b6ed936746e01f8ecf281f020953fbf1f01debd5657c4a383940b020b26507f6076334f91e2366c96e9ab279fb5158090352ea1c5b0c9274504f4f0e7053af24802e51e4568d164fe986834f41e55c8e850ce1f98458c0cfc9ab380b55285a55"
      },
      {
        "56".repeat(32),
        "882730e5d03f6b42c3abc26d3372625034e1d871b65a8a6b900a56dae22da98abbe1b68f85e49fe7652a55ec3d0591c20767677e33e5cbb1207315c41a9ac03be39c2e7668edc043d6cb1d9fd93033caa8a1c5b0e84bedaeb6c64972503a43eb"
      },
      {
        "ab".repeat(32),
        "91347bccf740d859038fcdcaf233eeceb2a436bcaaee9b2aa3bfb70efe29dfb2677562ccbea1c8e061fb9971b0753c240622fab78489ce96768259fc01360346da5b9f579e5da0d941e4c6ba18a0e64906082375394f337fa1af2b7127b0d121"
      }
    };
    try (Arena arena = Arena.ofConfined()) {
      final MemorySegment scalar = Blst.allocateScalar(arena);
      BLST.scalarFromBigEndian(secret, scalar);
      for (final String[] testCase : cases) {
        final byte[] signature = BLST.sign(scalar, HEX.parseHex(testCase[0]));
        assertThat(HEX.formatHex(signature)).isEqualTo(testCase[1]);
      }
    }
  }

  /** Every connection signs through one {@code Blst}, with scratch memory of its own call. */
  @Test
  void oneInstanceSignsFromSeveralThreadsWithoutMixingTheResults() throws Exception {
    final byte[] secret =
        HEX.parseHex("263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f21c278fe1462040e3");
    final int threads = 8;
    try (Arena arena = Arena.ofShared();
        ExecutorService pool = Executors.newFixedThreadPool(threads)) {
      final MemorySegment scalar = Blst.allocateScalar(arena);
      BLST.scalarFromBigEndian(secret, scalar);
      final List<Future<?>> results = new ArrayList<>();
      for (int t = 0; t < threads; t++) {
        final byte[] root = new byte[32];
        Arrays.fill(root, (byte) t);
        final byte[] expected = BLST.sign(scalar, root);
        results.add(
            pool.submit(
                () -> {
                  for (int i = 0; i < 200; i++) {
                    assertThat(BLST.sign(scalar, root)).isEqualTo(expected);
                  }
                  return null;
                }));
      }
      for (final Future<?> result : results) {
        result.get(60, TimeUnit.SECONDS);
      }
    }
  }

  @Test
  void zeroAndGroupOrderAreNotValidSecrets() {
    try (Arena arena = Arena.ofConfined()) {
      final MemorySegment scalar = Blst.allocateScalar(arena);
      BLST.scalarFromBigEndian(new byte[32], scalar);
      assertThat(BLST.isValidSecretKey(scalar)).isFalse();
      BLST.scalarFromBigEndian(
          HEX.parseHex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"), scalar);
      assertThat(BLST.isValidSecretKey(scalar)).isFalse();
      BLST.scalarFromBigEndian(
          HEX.parseHex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000"), scalar);
      assertThat(BLST.isValidSecretKey(scalar)).isTrue();
    }
  }
}
