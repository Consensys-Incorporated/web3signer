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
package tech.pegasys.web3signer.enclave.host;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HexFormat;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AesGcmTest {
  private static final byte[] KEY = new byte[32];

  static {
    Arrays.fill(KEY, (byte) 0x42);
  }

  private static final byte[] AAD = {1, 2, 3};
  private static final byte[] PLAINTEXT = {4, 5, 6, 7};

  private final AesGcm gcm = new AesGcm(KEY);

  @AfterEach
  void close() {
    gcm.close();
  }

  @Test
  void opensWhatItSeals() throws Exception {
    final AesGcm.Sealed sealed = gcm.seal(AAD, PLAINTEXT);
    assertThat(sealed.nonce()).hasSize(AesGcm.NONCE_SIZE);
    assertThat(gcm.open(AAD, sealed)).isEqualTo(PLAINTEXT);
  }

  @Test
  void opensWithAnotherInstanceOverTheSameKey() throws Exception {
    final AesGcm.Sealed sealed = gcm.seal(AAD, PLAINTEXT);
    try (AesGcm other = new AesGcm(KEY.clone())) {
      assertThat(other.open(AAD, sealed)).isEqualTo(PLAINTEXT);
    }
  }

  @Test
  void sealsAndOpensRepeatedly() throws Exception {
    final AesGcm.Sealed first = gcm.seal(AAD, PLAINTEXT);
    final AesGcm.Sealed second = gcm.seal(AAD, new byte[] {8});
    assertThat(gcm.open(AAD, first)).isEqualTo(PLAINTEXT);
    assertThat(gcm.open(AAD, second)).containsExactly(8);
    assertThat(gcm.open(AAD, first)).isEqualTo(PLAINTEXT);
  }

  @Test
  void keepsWorkingAfterAFailedOpen() throws Exception {
    final AesGcm.Sealed sealed = gcm.seal(AAD, PLAINTEXT);
    assertThatThrownBy(() -> gcm.open(new byte[] {9}, sealed))
        .isInstanceOf(GeneralSecurityException.class);
    assertThat(gcm.open(AAD, sealed)).isEqualTo(PLAINTEXT);
    assertThat(gcm.open(AAD, gcm.seal(AAD, PLAINTEXT))).isEqualTo(PLAINTEXT);
  }

  @Test
  void refusesOtherAdditionalData() {
    final AesGcm.Sealed sealed = gcm.seal(AAD, PLAINTEXT);
    assertThatThrownBy(() -> gcm.open(new byte[] {9}, sealed))
        .isInstanceOf(GeneralSecurityException.class);
  }

  @Test
  void refusesATamperedCiphertext() {
    final AesGcm.Sealed sealed = gcm.seal(AAD, PLAINTEXT);
    final byte[] tampered = sealed.ciphertext().clone();
    tampered[0] ^= 1;
    assertThatThrownBy(() -> gcm.open(AAD, new AesGcm.Sealed(sealed.nonce(), tampered)))
        .isInstanceOf(GeneralSecurityException.class);
  }

  @Test
  void refusesAnotherKey() {
    final AesGcm.Sealed sealed = gcm.seal(AAD, PLAINTEXT);
    final byte[] other = new byte[32];
    other[0] = 1;
    try (AesGcm otherGcm = new AesGcm(other)) {
      assertThatThrownBy(() -> otherGcm.open(AAD, sealed))
          .isInstanceOf(GeneralSecurityException.class);
    }
  }

  @Test
  void refusesAnAllZeroKey() {
    final AesGcm.Sealed sealed = gcm.seal(AAD, PLAINTEXT);
    try (AesGcm zero = new AesGcm(new byte[32])) {
      assertThatThrownBy(() -> zero.seal(AAD, PLAINTEXT))
          .isInstanceOf(IllegalStateException.class)
          .hasMessage("The AES-GCM key is all zeros; was it closed?");
      assertThatThrownBy(() -> zero.open(AAD, sealed)).isInstanceOf(IllegalStateException.class);
    }
  }

  @Test
  void refusesToSealOnceTheBorrowedKeyIsZeroed() {
    final byte[] key = KEY.clone();
    try (AesGcm borrowing = new AesGcm(key)) {
      borrowing.seal(AAD, PLAINTEXT);
      Arrays.fill(key, (byte) 0);
      assertThatThrownBy(() -> borrowing.seal(AAD, PLAINTEXT))
          .isInstanceOf(IllegalStateException.class)
          .hasMessage("The AES-GCM key is all zeros; was it closed?");
    }
  }

  @Test
  void usesAFreshNonceForEachSeal() {
    assertThat(gcm.seal(AAD, PLAINTEXT).nonce()).isNotEqualTo(gcm.seal(AAD, PLAINTEXT).nonce());
  }

  @ParameterizedTest
  @ValueSource(ints = {0, 11, 13, 16})
  void needsA12ByteNonce(final int size) {
    final AesGcm.Sealed sealed = gcm.seal(AAD, PLAINTEXT);
    assertThatThrownBy(() -> gcm.open(AAD, new AesGcm.Sealed(new byte[size], sealed.ciphertext())))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("AES-GCM nonce must be 12 bytes, not " + size);
  }

  @ParameterizedTest
  @ValueSource(ints = {16, 24, 31, 33})
  void needsA32ByteKey(final int size) {
    assertThatThrownBy(() -> new AesGcm(new byte[size]))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("AES-256 needs a 32-byte key, not " + size);
  }

  @Test
  void refusesUseAfterClose() {
    final AesGcm.Sealed sealed = gcm.seal(AAD, PLAINTEXT);
    gcm.close();
    assertThatThrownBy(() -> gcm.seal(AAD, PLAINTEXT))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("AES-GCM is closed");
    assertThatThrownBy(() -> gcm.open(AAD, sealed))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("AES-GCM is closed");
  }

  @Test
  void closesTwice() {
    gcm.close();
    gcm.close();
  }

  @Test
  void closesWithoutUse() {
    try (AesGcm unused = new AesGcm(KEY)) {
      assertThat(unused).isNotNull();
    }
  }

  @Test
  void opensThePublishedAes256GcmTestVector() throws Exception {
    // McGrew and Viega, "The Galois/Counter Mode of Operation", test case 16
    final HexFormat hex = HexFormat.of();
    try (AesGcm vector =
        new AesGcm(
            hex.parseHex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"))) {
      final AesGcm.Sealed sealed =
          new AesGcm.Sealed(
              hex.parseHex("cafebabefacedbaddecaf888"),
              hex.parseHex(
                  "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                      + "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
                      + "76fc6ece0f4e1768cddf8853bb2d551b"));
      assertThat(vector.open(hex.parseHex("feedfacedeadbeeffeedfacedeadbeefabaddad2"), sealed))
          .isEqualTo(
              hex.parseHex(
                  "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                      + "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"));
    }
  }
}
