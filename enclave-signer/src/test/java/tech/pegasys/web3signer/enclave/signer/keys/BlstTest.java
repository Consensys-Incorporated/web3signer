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

import static org.assertj.core.api.Assertions.assertThat;

import tech.pegasys.teku.bls.BLS;
import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.teku.bls.BLSSecretKey;
import tech.pegasys.web3signer.enclave.signer.BlstTestLibrary;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.security.SecureRandom;
import java.util.HexFormat;

import org.apache.tuweni.bytes.Bytes;
import org.junit.jupiter.api.Test;

class BlstTest {
  private static final SecureRandom RANDOM = new SecureRandom();
  private static final HexFormat HEX = HexFormat.of();
  private static final Blst BLST = new Blst(BlstTestLibrary.path());

  private byte[] publicKey(final Arena arena, final Blst.Scratch scratch, final byte[] secret) {
    final MemorySegment scalar = Blst.allocateScalar(arena);
    BLST.scalarFromBigEndian(secret, 0, scalar);
    assertThat(BLST.isValidSecretKey(scalar)).isTrue();
    final byte[] publicKey = new byte[48];
    BLST.publicKey(scratch, scalar, publicKey, 0);
    return publicKey;
  }

  @Test
  void knownAnswer() {
    try (Arena arena = Arena.ofConfined()) {
      final byte[] publicKey =
          publicKey(
              arena,
              new Blst.Scratch(arena),
              HEX.parseHex("25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866"));
      assertThat(HEX.formatHex(publicKey))
          .isEqualTo(
              "a99a76ed7796f7be22d5b7e85deeb7c5677e88e511e0b337618f8c4eb61349b4bf2d153f649f7b53359fe8b94a38e44c");
    }
  }

  /**
   * Signatures from the Ethereum BLS test vectors (ethereum/bls12-381-tests v0.1.2,
   * sign/sign_case_*): one key and three signing roots. They are fixed values that libblst did not
   * produce, unlike the comparison with Teku, which calls the same libblst.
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
      final Blst.Scratch scratch = new Blst.Scratch(arena);
      final MemorySegment scalar = Blst.allocateScalar(arena);
      BLST.scalarFromBigEndian(secret, 0, scalar);
      for (final String[] testCase : cases) {
        final byte[] signature = new byte[96];
        BLST.sign(scratch, scalar, HEX.parseHex(testCase[0]), 0, signature, 0);
        assertThat(HEX.formatHex(signature)).isEqualTo(testCase[1]);
      }
    }
  }

  @Test
  void matchesTekuForRandomKeysAndSigningRoots() {
    try (Arena arena = Arena.ofConfined()) {
      final Blst.Scratch scratch = new Blst.Scratch(arena);
      for (int i = 0; i < 200; i++) {
        final BLSKeyPair keyPair = BLSKeyPair.random(RANDOM);
        final byte[] secret = keyPair.getSecretKey().toBytes().toArrayUnsafe();
        final byte[] message = new byte[32];
        RANDOM.nextBytes(message);

        final MemorySegment scalar = Blst.allocateScalar(arena);
        BLST.scalarFromBigEndian(secret, 0, scalar);
        final byte[] publicKey = new byte[48];
        BLST.publicKey(scratch, scalar, publicKey, 0);
        final byte[] signature = new byte[96];
        BLST.sign(scratch, scalar, message, 0, signature, 0);

        assertThat(publicKey).isEqualTo(keyPair.getPublicKey().toBytesCompressed().toArrayUnsafe());
        assertThat(signature)
            .isEqualTo(
                BLS.sign(keyPair.getSecretKey(), Bytes.wrap(message))
                    .toBytesCompressed()
                    .toArrayUnsafe());
      }
    }
  }

  @Test
  void signsAtAnOffsetInsideABuffer() {
    final BLSSecretKey secretKey =
        BLSSecretKey.fromBytes(
            org.apache.tuweni.bytes.Bytes32.fromHexString(
                "25295f0d1d592a90b333e26e85149708208e9f8e8bc18f6c77bd62f8ad7a6866"));
    final byte[] buffer = new byte[100];
    RANDOM.nextBytes(buffer);
    try (Arena arena = Arena.ofConfined()) {
      final Blst.Scratch scratch = new Blst.Scratch(arena);
      final MemorySegment scalar = Blst.allocateScalar(arena);
      BLST.scalarFromBigEndian(secretKey.toBytes().toArrayUnsafe(), 0, scalar);
      final byte[] out = new byte[110];
      BLST.sign(scratch, scalar, buffer, 10, out, 7);
      final Bytes expected = BLS.sign(secretKey, Bytes.wrap(buffer, 10, 32)).toBytesCompressed();
      assertThat(Bytes.wrap(out, 7, 96)).isEqualTo(expected);
    }
  }

  @Test
  void zeroAndGroupOrderAreNotValidSecrets() {
    try (Arena arena = Arena.ofConfined()) {
      final MemorySegment scalar = Blst.allocateScalar(arena);
      BLST.scalarFromBigEndian(new byte[32], 0, scalar);
      assertThat(BLST.isValidSecretKey(scalar)).isFalse();
      BLST.scalarFromBigEndian(
          HEX.parseHex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"),
          0,
          scalar);
      assertThat(BLST.isValidSecretKey(scalar)).isFalse();
      BLST.scalarFromBigEndian(
          HEX.parseHex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000"),
          0,
          scalar);
      assertThat(BLST.isValidSecretKey(scalar)).isTrue();
    }
  }
}
